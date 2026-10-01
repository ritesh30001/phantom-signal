"""
selftest.py — the single runnable check for the physics-aware core.

Runs the controller against a FAKE clock so there is no real waiting.
Covers the claims you will make to judges:
  - green respects a minimum
  - amber and all-red are fixed
  - a "skip amber" / early-switch request is deferred, not instant
  - a conflicting-green command is refused and latches flashing red
  - sensors never jump

Run:  python -m gateway.selftest
"""

from gateway.controller import (
    Controller, Command, Phase, Mode,
    MIN_GREEN, AMBER_TIME, ALL_RED_TIME,
)
from gateway.sensors import SensorModel


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def run_until(ctrl, clk, target_phase, max_seconds=200, step=0.1):
    steps = int(max_seconds / step)
    for _ in range(steps):
        ctrl.tick()
        if ctrl.phase == target_phase:
            return True
        clk.advance(step)
    return False


def test_timings():
    clk = FakeClock()
    c = Controller(clock=clk)
    assert c.phase == Phase.NS_GREEN

    # green should still be green well before MIN_GREEN
    clk.advance(MIN_GREEN - 1.0)
    c.tick()
    assert c.phase == Phase.NS_GREEN, "green ended too early"

    # push past nominal green; should move to amber
    clk.advance(c.green_time)
    c.tick()
    assert c.phase == Phase.NS_AMBER, f"expected amber, got {c.phase}"

    # amber is fixed: not done before AMBER_TIME
    clk.advance(AMBER_TIME - 0.5)
    c.tick()
    assert c.phase == Phase.NS_AMBER, "amber ended early"
    clk.advance(1.0)
    c.tick()
    assert c.phase == Phase.ALL_RED, f"expected all-red, got {c.phase}"

    # all-red clearance is fixed
    clk.advance(ALL_RED_TIME - 0.5)
    c.tick()
    assert c.phase == Phase.ALL_RED, "all-red ended early"
    clk.advance(1.0)
    c.tick()
    assert c.phase == Phase.EW_GREEN, f"expected EW green, got {c.phase}"
    print("  ok  timings: green>=min, amber fixed, all-red fixed")


def test_deferred_switch():
    """An attacker asking for EW green mid-NS-green must wait out the min + amber + all-red."""
    clk = FakeClock()
    c = Controller(clock=clk)
    assert c.phase == Phase.NS_GREEN

    # 2s into green, attacker demands EW now
    clk.advance(2.0)
    res = c.submit(Command(kind="request_green", value="ew", source="modbus"))
    assert res["accepted"] and not res["applied_now"], "switch should be deferred"
    c.tick()
    assert c.phase == Phase.NS_GREEN, "switch applied instantly — honeypot tell!"

    # it should flip only after MIN_GREEN, then through amber + all-red
    assert run_until(c, clk, Phase.NS_AMBER), "never left green"
    assert run_until(c, clk, Phase.EW_GREEN), "never reached EW green"
    # and it respected the minimum green (started at t=0, min=10)
    assert clk.t >= MIN_GREEN, "switched before minimum green elapsed"
    print("  ok  deferred switch: early-green request honored only after min-time")


def test_conflict_latches_flash():
    clk = FakeClock()
    faults = []
    c = Controller(clock=clk, on_event=lambda e: faults.append(e) if e["type"] == "conflict_fault" else None)

    res = c.submit(Command(kind="force", value={"ns": "G", "ew": "G"}, source="modbus"))
    assert not res["applied_now"], "conflict should never apply"
    assert c.phase == Phase.FLASH_RED, "conflict did not drop to flashing red"
    assert c.fault_reason and "conflict" in c.fault_reason.lower()
    assert len(faults) == 1, "conflict_fault not logged"

    # latched: further commands (except reset) do nothing
    c.submit(Command(kind="request_green", value="ns", source="http"))
    for _ in range(100):
        c.tick(); clk.advance(0.5)
    assert c.phase == Phase.FLASH_RED, "fault did not latch"

    # reset via mode change clears it
    c.submit(Command(kind="set_mode", value="auto", source="http"))
    assert c.phase != Phase.FLASH_RED, "reset did not clear fault"
    assert c.fault_reason is None
    print("  ok  conflict monitor: forced conflicting greens -> latched flash -> reset clears")


def test_green_time_clamped():
    clk = FakeClock()
    c = Controller(clock=clk)
    res = c.submit(Command(kind="set_green_time", value=2, source="modbus"))
    assert res["accepted"] and c.green_time >= MIN_GREEN, "green time not clamped up"
    res = c.submit(Command(kind="set_green_time", value=9999, source="modbus"))
    assert c.green_time <= 120.0, "green time not clamped down"
    print("  ok  green-time clamp: accepts attacker value, applies a safe one")


def test_sensors_never_jump():
    clk = FakeClock()
    s = SensorModel(clock=clk)
    prev = s.read()
    max_step = 0.0
    for _ in range(300):
        clk.advance(0.1)
        s.on_phase("NS_GREEN")
        cur = s.read()
        for k in ("ns_count", "ew_count", "lamp_ma"):
            step = abs(cur[k] - prev[k])
            max_step = max(max_step, step)
        prev = cur
    # loop counts and current change gradually, never teleport
    assert max_step < 50, f"a sensor jumped by {max_step} in one tick — unrealistic"
    print(f"  ok  sensors: gradual only (max single-tick delta {max_step:.1f})")


def main():
    print("Phantom Signal — controller self-test")
    test_timings()
    test_deferred_switch()
    test_conflict_latches_flash()
    test_green_time_clamped()
    test_sensors_never_jump()
    print("ALL PASS")


if __name__ == "__main__":
    main()
