"""
modbus_server.py — Modbus TCP attack surface (pymodbus 3.x async).

Register map (what a real traffic controller might expose, deliberately):
  Holding registers (read/write by attacker):
    HR0  mode           0=auto 1=manual 2=flash
    HR1  ns_command     0=none 1=request-green
    HR2  ew_command     0=none 1=request-green
    HR3  green_time     seconds (clamped by controller)
    HR4  force_ns       aspect code to force NS (0=R 1=A 2=G)   <- the dangerous one
    HR5  force_ew       aspect code to force EW
  Input registers (read-only, reflect live state):
    IR0  phase code
    IR1  ns aspect  (0=R 1=A 2=G 3=flash)
    IR2  ew aspect
    IR3  ns loop count
    IR4  ew loop count
    IR5  lamp current mA
    IR6  in_fault (0/1)

Every attacker write is routed through controller.submit() so the conflict
monitor and timing rules always apply. The datastore is a thin shim that
logs reads/writes and translates them into Command objects.
"""

from __future__ import annotations

import asyncio
import random

from pymodbus.datastore import ModbusServerContext, ModbusSlaveContext
from pymodbus.datastore import ModbusSequentialDataBlock
from pymodbus.server import StartAsyncTcpServer
from pymodbus.device import ModbusDeviceIdentification

from . import config
from .controller import Controller, Command, Phase

ASPECT_CODE = {"R": 0, "A": 1, "G": 2, "FR": 3}
PHASE_CODE = {p.value: i for i, p in enumerate(Phase)}


class LoggingDataBlock(ModbusSequentialDataBlock):
    """A holding-register block that reports writes to the controller + log."""

    def __init__(self, values, controller: Controller, store, kind: str):
        super().__init__(0, values)
        self._controller = controller
        self._store = store
        self._kind = kind   # "hr" or "ir"

    def setValues(self, address, values):
        super().setValues(address, values)
        if self._kind != "hr":
            return
        # peer IP isn't passed into the datablock by pymodbus; we tag modbus
        # generically and rely on the connection log. Use a sentinel ip.
        ip = getattr(self._controller, "_last_modbus_ip", "modbus-peer")
        for i, v in enumerate(values):
            reg = address + i  # zero_mode=True => address is already 0-based
            self._route_write(reg, int(v), ip)

    def _route_write(self, reg: int, v: int, ip: str):
        c = self._controller
        if reg == 0:
            mode = {0: "auto", 1: "manual", 2: "flash"}.get(v, "auto")
            r = c.submit(Command(kind="set_mode", value=mode, source="modbus"))
            self._store.log_event(ip, "modbus", "set_mode", reg=reg, value=v, mode=mode, result=r["note"])
        elif reg == 1 and v == 1:
            r = c.submit(Command(kind="request_green", value="ns", source="modbus"))
            self._store.log_event(ip, "modbus", "write", reg=reg, value=v, request="ns_green", result=r["note"])
        elif reg == 2 and v == 1:
            r = c.submit(Command(kind="request_green", value="ew", source="modbus"))
            self._store.log_event(ip, "modbus", "write", reg=reg, value=v, request="ew_green", result=r["note"])
        elif reg == 3:
            r = c.submit(Command(kind="set_green_time", value=v, source="modbus"))
            self._store.log_event(ip, "modbus", "green_time_set", reg=reg, value=v, result=r["note"])
        elif reg in (4, 5):
            # force aspect — the conflict trigger. HR4 = NS, HR5 = EW.
            # Read whichever companion register was not just written, so the
            # forced {ns, ew} state reflects both force registers together.
            code2aspect = {0: "R", 1: "A", 2: "G"}
            raw_ns = v if reg == 4 else int(self.getValues(4, 1)[0])   # HR4 (0-based)
            raw_ew = v if reg == 5 else int(self.getValues(5, 1)[0])   # HR5 (0-based)
            f_ns = code2aspect.get(raw_ns, "R")
            f_ew = code2aspect.get(raw_ew, "R")
            r = c.submit(Command(kind="force", value={"ns": f_ns, "ew": f_ew}, source="modbus"))
            self._store.log_event(ip, "modbus", "force", reg=reg, value=v,
                                  forced={"ns": f_ns, "ew": f_ew}, result=r["note"])

    def getValues(self, address, count=1):
        return super().getValues(address, count)


async def refresh_input_registers(context, controller, sensors):
    """Keep IR block in sync with the live controller state + sensors."""
    slave = context[0]
    while True:
        snap = controller.snapshot()
        s = sensors.read()
        asp = snap["aspects"]
        ir = [
            PHASE_CODE.get(snap["phase"], 0),
            ASPECT_CODE.get(asp["ns"], 0),
            ASPECT_CODE.get(asp["ew"], 0),
            int(s["ns_count"]),
            int(s["ew_count"]),
            int(s["lamp_ma"]),
            1 if snap["in_fault"] else 0,
        ]
        # function code 4 = input registers
        slave.setValues(4, 0, ir)
        await asyncio.sleep(0.2)


async def start_modbus(controller: Controller, sensors, store):
    hr = LoggingDataBlock([0] * 16, controller, store, "hr")
    ir = ModbusSequentialDataBlock(0, [0] * 16)
    slave = ModbusSlaveContext(hr=hr, ir=ir, zero_mode=True)
    context = ModbusServerContext(slaves=slave, single=True)

    ident = ModbusDeviceIdentification()
    ident.VendorName = config.DEVICE_VENDOR
    ident.ProductCode = config.DEVICE_MODEL
    ident.ModelName = f"{config.DEVICE_MODEL} Traffic Controller"
    ident.MajorMinorRevision = config.DEVICE_FW

    asyncio.create_task(refresh_input_registers(context, controller, sensors))
    store.log_event("local", "system", "service_up", service="modbus",
                    port=config.MODBUS_PORT)
    await StartAsyncTcpServer(
        context=context, identity=ident,
        address=(config.MODBUS_HOST, config.MODBUS_PORT),
    )
