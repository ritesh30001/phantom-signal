"""
sensors.py — believable loop-detector counts and lamp current.

Deception rule 4: sensor values have noise, follow time of day, and change
gradually after a phase change. They never jump. An attacker reading these
over Modbus/HMI sees a system that behaves like physics, not like a script.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class SensorModel:
    clock: Callable[[], float] = time.monotonic
    # current smoothed values
    ns_count: float = 8.0
    ew_count: float = 6.0
    lamp_ma: float = 420.0          # total lamp current, mA
    # targets the smoothed values chase (inertia, rule 4)
    _ns_target: float = 8.0
    _ew_target: float = 6.0
    _lamp_target: float = 420.0
    _last: float = field(default=0.0)
    _phase: str = "NS_GREEN"

    def __post_init__(self):
        self._last = self.clock()
        random.seed()  # non-deterministic jitter; selftest only checks step size

    def on_phase(self, phase: str):
        """Called when the controller changes phase; retargets lamp current."""
        self._phase = phase
        # green lamps draw a bit more than red; amber a spike. Set a target,
        # the read() smoother ramps toward it over ~1-2 s (never a jump).
        base = 400.0
        if phase in ("NS_AMBER", "EW_AMBER"):
            base = 470.0
        elif phase in ("NS_GREEN", "EW_GREEN"):
            base = 430.0
        elif phase == "ALL_RED":
            base = 390.0
        elif phase == "FLASH_RED":
            base = 300.0
        self._lamp_target = base + random.uniform(-8, 8)

    def _time_of_day_factor(self) -> float:
        # a slow diurnal curve so counts look like real traffic
        # (uses wall clock; peaks ~08:00 and ~18:00)
        h = (time.time() % 86400) / 3600.0
        morning = math.exp(-((h - 8) ** 2) / 4.0)
        evening = math.exp(-((h - 18) ** 2) / 4.0)
        return 0.3 + morning + evening   # ~0.3 at night, ~1.3 at peak

    def read(self) -> dict:
        now = self.clock()
        dt = max(0.0, now - self._last)
        self._last = now

        tod = self._time_of_day_factor()
        # retarget vehicle counts slowly; the direction with green drains faster
        self._ns_target = 20 * tod * (0.6 if self._phase == "NS_GREEN" else 1.0)
        self._ew_target = 16 * tod * (0.6 if self._phase == "EW_GREEN" else 1.0)

        # exponential smoothing toward targets => inertia, no jumps
        k = 1 - math.exp(-dt / 1.2) if dt > 0 else 0.0
        self.ns_count += (self._ns_target - self.ns_count) * k + random.uniform(-0.4, 0.4)
        self.ew_count += (self._ew_target - self.ew_count) * k + random.uniform(-0.4, 0.4)
        self.lamp_ma += (self._lamp_target - self.lamp_ma) * k + random.uniform(-1.5, 1.5)

        self.ns_count = max(0.0, self.ns_count)
        self.ew_count = max(0.0, self.ew_count)

        return {
            "ns_count": round(self.ns_count, 1),
            "ew_count": round(self.ew_count, 1),
            "lamp_ma": round(self.lamp_ma, 1),
        }
