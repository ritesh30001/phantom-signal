"""
controller.py — the physics-aware core of Phantom Signal.

This is the ONLY place that mutates traffic-light state. Every protocol
(Modbus, HTTP HMI, MQTT) submits commands here and reads snapshot() here,
so the three surfaces can never disagree (deception rule 5).

A 2-phase junction: North-South and East-West. Opposite approaches share
a phase (N=S, E=W), which is how real 2-phase controllers work and halves
the ESP32 wiring.

Phases:  NS_GREEN -> NS_AMBER -> ALL_RED -> EW_GREEN -> EW_AMBER -> ALL_RED -> NS_GREEN ...
Fault:   FLASH_RED (fail-safe; entered on a conflict, latched until reset)

Timing is real (rule 1):
    GREEN  >= MIN_GREEN seconds
    AMBER  == AMBER_TIME seconds (fixed)
    ALL_RED == ALL_RED_TIME seconds (clearance)

The controller is driven by tick(now). It takes an injectable clock so the
self-test can run it against a fake clock with no real waiting.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional


# ---- tunables (deception rule 1: believable, real-world timings) ----
MIN_GREEN = 10.0      # a command cannot cut green shorter than this
AMBER_TIME = 3.0      # fixed amber
ALL_RED_TIME = 2.0    # all-red clearance interval
DEFAULT_GREEN = 12.0  # nominal green when no setpoint pressure


class Phase(str, Enum):
    NS_GREEN = "NS_GREEN"
    NS_AMBER = "NS_AMBER"
    EW_GREEN = "EW_GREEN"
    EW_AMBER = "EW_AMBER"
    ALL_RED = "ALL_RED"
    FLASH_RED = "FLASH_RED"


class Mode(str, Enum):
    AUTO = "auto"       # cycles on its own
    MANUAL = "manual"   # holds until commanded
    FLASH = "flash"     # maintenance flash


# Lamp aspects per direction, derived from phase. ("R","A","G")
# This is what the ESP32 renders and what sensors/HMI report.
def aspects_for(phase: Phase) -> dict:
    if phase == Phase.NS_GREEN:
        return {"ns": "G", "ew": "R"}
    if phase == Phase.NS_AMBER:
        return {"ns": "A", "ew": "R"}
    if phase == Phase.EW_GREEN:
        return {"ns": "R", "ew": "G"}
    if phase == Phase.EW_AMBER:
        return {"ns": "R", "ew": "A"}
    if phase == Phase.ALL_RED:
        return {"ns": "R", "ew": "R"}
    # FLASH_RED -> both flashing red; ESP32 does the blink locally
    return {"ns": "FR", "ew": "FR"}


@dataclass
class Command:
    """A command submitted by an attacker via any protocol."""
    kind: str                 # "set_mode" | "request_green" | "set_green_time" | "force"
    value: object = None
    source: str = "unknown"   # "modbus" | "http" | "mqtt"
    at: float = 0.0


@dataclass
class Controller:
    clock: Callable[[], float] = time.monotonic
    mode: Mode = Mode.AUTO
    phase: Phase = Phase.NS_GREEN
    green_time: float = DEFAULT_GREEN
    phase_started: float = field(default=0.0)
    fault_reason: Optional[str] = None
    # a deferred phase change requested mid-phase (e.g. "skip amber"/"go EW now")
    pending_request: Optional[str] = None   # "ns" | "ew" | None
    on_event: Optional[Callable[[dict], None]] = None  # hook for logging

    def __post_init__(self):
        self.phase_started = self.clock()

    # ---- helpers ----
    def _elapsed(self) -> float:
        return self.clock() - self.phase_started

    def _enter(self, phase: Phase):
        self.phase = phase
        self.phase_started = self.clock()

    def _log(self, kind: str, **data):
        if self.on_event:
            evt = {"type": kind, "phase": self.phase.value, "mode": self.mode.value}
            evt.update(data)
            self.on_event(evt)

    def _enter_fault(self, reason: str):
        self.fault_reason = reason
        self.mode = Mode.FLASH
        self._enter(Phase.FLASH_RED)
        self._log("conflict_fault", reason=reason)

    # ---- command intake (called by protocol servers) ----
    def submit(self, cmd: Command) -> dict:
        """
        Accept a command. Returns a small dict describing what happened.
        Note: "accepted" does NOT mean "applied now" — a green request is
        queued and only takes effect after the current phase finishes its
        minimum timings (deception rule 1: deferred, like a real controller).
        """
        cmd.at = self.clock()
        result = {"accepted": True, "applied_now": False, "note": ""}

        if self.phase == Phase.FLASH_RED and cmd.kind != "set_mode":
            # latched fault: nothing but a mode change (reset) is honored
            result.update(accepted=True, applied_now=False,
                          note="controller in fault; command queued but ignored until reset")
            self._log("cmd_while_fault", source=cmd.source, cmd_kind=cmd.kind)
            return result

        if cmd.kind == "set_mode":
            return self._cmd_set_mode(cmd, result)
        if cmd.kind == "request_green":
            return self._cmd_request_green(cmd, result)
        if cmd.kind == "set_green_time":
            return self._cmd_set_green_time(cmd, result)
        if cmd.kind == "force":
            return self._cmd_force(cmd, result)

        result.update(accepted=False, note=f"unknown command {cmd.kind}")
        return result

    def _cmd_set_mode(self, cmd, result):
        want = str(cmd.value).lower()
        try:
            new_mode = Mode(want)
        except ValueError:
            result.update(accepted=False, note=f"bad mode {cmd.value}")
            return result
        prev = self.mode
        self.mode = new_mode
        if new_mode == Mode.FLASH:
            self._enter(Phase.FLASH_RED)
        elif prev == Mode.FLASH and new_mode in (Mode.AUTO, Mode.MANUAL):
            # leaving flash = a reset to a clean state
            self.fault_reason = None
            self._enter(Phase.ALL_RED)
        self._log("mode_change", source=cmd.source, frm=prev.value, to=new_mode.value)
        result.update(applied_now=True, note=f"mode {prev.value}->{new_mode.value}")
        return result

    def _cmd_request_green(self, cmd, result):
        want = str(cmd.value).lower()
        if want not in ("ns", "ew"):
            result.update(accepted=False, note="green request must be ns|ew")
            return result
        self.pending_request = want
        self._log("green_requested", source=cmd.source, dir=want)
        result.update(note=f"{want} green queued; applies after current phase min-time")
        return result

    def _cmd_set_green_time(self, cmd, result):
        try:
            v = float(cmd.value)
        except (TypeError, ValueError):
            result.update(accepted=False, note="green time not a number")
            return result
        # clamp to a believable band; accept the command either way (rule 6)
        clamped = max(MIN_GREEN, min(120.0, v))
        self.green_time = clamped
        self._log("green_time_set", source=cmd.source, requested=v, applied=clamped)
        result.update(applied_now=True,
                      note=f"green time {clamped}s (requested {v}s)")
        return result

    def _cmd_force(self, cmd, result):
        """
        The dangerous one: an attacker forcing conflicting greens.
        value is a dict like {"ns":"G","ew":"G"}. The conflict monitor
        (rule 2) refuses any state with two conflicting greens and drops
        to flashing red instead — exactly what a real safety controller does.
        """
        req = cmd.value if isinstance(cmd.value, dict) else {}
        ns = str(req.get("ns", "R")).upper()
        ew = str(req.get("ew", "R")).upper()
        if ns in ("G", "A") and ew in ("G", "A"):
            self._enter_fault(reason=f"conflicting aspects forced ns={ns} ew={ew} via {cmd.source}")
            result.update(applied_now=False,
                          note="CONFLICT refused; controller dropped to flashing red")
            return result
        # a non-conflicting forced state is allowed but still goes via a phase
        if ns == "G":
            self.pending_request = "ns"
        elif ew == "G":
            self.pending_request = "ew"
        self._log("force_accepted", source=cmd.source, ns=ns, ew=ew)
        result.update(note="forced state queued (non-conflicting)")
        return result

    # ---- the clock-driven tick ----
    def tick(self):
        """Advance the state machine. Call frequently (e.g. 10 Hz)."""
        if self.mode == Mode.FLASH or self.phase == Phase.FLASH_RED:
            return
        e = self._elapsed()
        p = self.phase

        if p == Phase.NS_GREEN:
            min_done = e >= MIN_GREEN
            nominal_done = e >= self.green_time
            wants_switch = self.pending_request == "ew"
            if (nominal_done or (wants_switch and min_done)):
                self._enter(Phase.NS_AMBER)
                self._log("phase_change", to="NS_AMBER")
        elif p == Phase.NS_AMBER:
            if e >= AMBER_TIME:
                self._enter(Phase.ALL_RED)
                self._log("phase_change", to="ALL_RED")
        elif p == Phase.ALL_RED:
            if e >= ALL_RED_TIME:
                # decide next green: honor a pending request, else alternate
                nxt = Phase.EW_GREEN
                if self.pending_request == "ns":
                    nxt = Phase.NS_GREEN
                elif self.pending_request == "ew":
                    nxt = Phase.EW_GREEN
                else:
                    # alternate based on what we just cleared
                    nxt = Phase.EW_GREEN if self._last_green() == "ns" else Phase.NS_GREEN
                self.pending_request = None
                if self.mode == Mode.MANUAL:
                    # in manual, hold all-red until a request arrives
                    if self._no_request_pending():
                        return
                self._enter(nxt)
                self._log("phase_change", to=nxt.value)
                self._remember_green(nxt)
        elif p == Phase.EW_GREEN:
            min_done = e >= MIN_GREEN
            nominal_done = e >= self.green_time
            wants_switch = self.pending_request == "ns"
            if (nominal_done or (wants_switch and min_done)):
                self._enter(Phase.EW_AMBER)
                self._log("phase_change", to="EW_AMBER")
        elif p == Phase.EW_AMBER:
            if e >= AMBER_TIME:
                self._enter(Phase.ALL_RED)
                self._log("phase_change", to="ALL_RED")

    # track which direction last had green so ALL_RED alternates correctly
    _last: str = "ns"

    def _last_green(self) -> str:
        return self._last

    def _remember_green(self, phase: Phase):
        if phase == Phase.NS_GREEN:
            self._last = "ns"
        elif phase == Phase.EW_GREEN:
            self._last = "ew"

    def _no_request_pending(self) -> bool:
        return self.pending_request is None

    # ---- read model (every protocol reads this; single source of truth) ----
    def snapshot(self) -> dict:
        return {
            "mode": self.mode.value,
            "phase": self.phase.value,
            "aspects": aspects_for(self.phase),
            "green_time": self.green_time,
            "in_fault": self.phase == Phase.FLASH_RED,
            "fault_reason": self.fault_reason,
            "phase_elapsed": round(self._elapsed(), 2),
        }
