"""
app.py — single-process entrypoint. One event loop runs:
  - the controller tick loop (the only state mutator)
  - the Modbus TCP server
  - the MQTT bridge (+ ESP32 state publisher)
  - the FastAPI web HMI (:80)
  - the FastAPI defender dashboard (:8080, localhost)

Run:  sudo python -m gateway.app       (sudo only because of port 80/502)
"""

from __future__ import annotations

import asyncio
import time

import uvicorn

from . import config
from .controller import Controller
from .sensors import SensorModel
from .events import EventStore
from .hmi import build_hmi
from .dashboard import build_dashboard
from .modbus_server import start_modbus
from .mqtt_bridge import run_mqtt


async def tick_loop(controller: Controller, sensors: SensorModel, store: EventStore):
    """Drive the state machine; mirror phase changes into the sensor model."""
    last_phase = controller.snapshot()["phase"]
    period = 1.0 / config.TICK_HZ
    while True:
        controller.tick()
        snap = controller.snapshot()
        if snap["phase"] != last_phase:
            sensors.on_phase(snap["phase"])
            store.log_event("local", "system", "phase_change",
                            to=snap["phase"], mode=snap["mode"],
                            in_fault=snap["in_fault"])
            last_phase = snap["phase"]
        await asyncio.sleep(period)


async def serve(app, host, port):
    cfg = uvicorn.Config(app, host=host, port=port, log_level="warning",
                         access_log=False, loop="asyncio")
    server = uvicorn.Server(cfg)
    await server.serve()


async def main():
    store = EventStore()
    controller = Controller(clock=time.monotonic,
                            on_event=lambda e: _controller_event(store, e))
    sensors = SensorModel(clock=time.monotonic)
    sensors.on_phase(controller.snapshot()["phase"])

    hmi = build_hmi(controller, sensors, store)
    dash = build_dashboard(controller, sensors, store)

    store.log_event("local", "system", "startup",
                    device=f"{config.DEVICE_VENDOR} {config.DEVICE_MODEL}",
                    fw=config.DEVICE_FW)

    await asyncio.gather(
        tick_loop(controller, sensors, store),
        start_modbus(controller, sensors, store),
        run_mqtt(controller, sensors, store),
        serve(hmi, config.HMI_HOST, config.HMI_PORT),
        serve(dash, config.DASH_HOST, config.DASH_PORT),
    )


def _controller_event(store: EventStore, e: dict):
    # controller-internal events (conflict_fault, phase_change, cmd_while_fault)
    kind = e.pop("type", "controller")
    store.log_event("local", "system", kind, **e)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nPhantom Signal stopped.")
