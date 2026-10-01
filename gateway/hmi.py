"""
hmi.py — the fake web HMI (attack surface on :80).

Deliberately weak (deception rule 6): default creds, a leaked /config.bak,
an old server banner, and a manual-control form. Every interaction is logged
with the attacker's real source IP. Replies carry 40-120 ms jitter (rule 3)
so the service never answers suspiciously fast.

All control actions route through controller.submit() — the HMI cannot put the
junction into an unsafe state any more than Modbus can.
"""

from __future__ import annotations

import asyncio
import random

from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

from . import config
from .controller import Controller, Command


def build_hmi(controller: Controller, sensors, store) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    async def jitter():
        await asyncio.sleep(random.uniform(config.JITTER_MIN, config.JITTER_MAX))

    def ip_of(request: Request) -> str:
        # honor X-Forwarded-For if the honeywall proxies; else peer
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    @app.middleware("http")
    async def banner_and_jitter(request: Request, call_next):
        await jitter()
        resp: Response = await call_next(request)
        resp.headers["Server"] = config.HTTP_SERVER_BANNER
        resp.headers["X-Controller"] = f"{config.DEVICE_VENDOR} {config.DEVICE_MODEL}"
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        store.log_event(ip_of(request), "http", "scan", path="/",
                        ua=request.headers.get("user-agent", ""))
        snap = controller.snapshot()
        return _PAGE_LOGIN if True else _PAGE_LOGIN  # login gate

    @app.post("/login", response_class=HTMLResponse)
    async def login(request: Request, username: str = Form(""), password: str = Form("")):
        ok = (username == config.BAIT_USER and password == config.BAIT_PASS)
        store.log_event(ip_of(request), "http", "login",
                        username=username, ok=ok)
        if not ok:
            return HTMLResponse(_PAGE_LOGIN_BAD, status_code=401)
        snap = controller.snapshot()
        return HTMLResponse(_render_panel(snap, sensors.read()))

    @app.get("/config.bak", response_class=PlainTextResponse)
    async def config_bak(request: Request):
        # the juicy bait — looks like a forgotten backup
        store.log_event(ip_of(request), "http", "read", path="/config.bak",
                        bait=True, ua=request.headers.get("user-agent", ""))
        return PlainTextResponse(_CONFIG_BAK)

    @app.get("/api/status")
    async def status(request: Request):
        store.log_event(ip_of(request), "http", "read", path="/api/status")
        snap = controller.snapshot()
        return JSONResponse({
            "device": {"vendor": config.DEVICE_VENDOR, "model": config.DEVICE_MODEL,
                       "fw": config.DEVICE_FW, "serial": config.DEVICE_SERIAL},
            "state": snap, "sensors": sensors.read(),
        })

    @app.post("/api/control")
    async def control(request: Request):
        body = {}
        try:
            body = await request.json()
        except Exception:
            form = await request.form()
            body = dict(form)
        ip = ip_of(request)
        note = "no-op"
        if "mode" in body:
            r = controller.submit(Command(kind="set_mode", value=body["mode"], source="http"))
            note = r["note"]
            store.log_event(ip, "http", "set_mode", value=body["mode"], result=note)
        if "request_green" in body:
            r = controller.submit(Command(kind="request_green", value=body["request_green"], source="http"))
            note = r["note"]
            store.log_event(ip, "http", "write", request=body["request_green"], result=note)
        if "green_time" in body:
            r = controller.submit(Command(kind="set_green_time", value=body["green_time"], source="http"))
            note = r["note"]
            store.log_event(ip, "http", "green_time_set", value=body["green_time"], result=note)
        if "force" in body:
            r = controller.submit(Command(kind="force", value=body["force"], source="http"))
            note = r["note"]
            store.log_event(ip, "http", "force", forced=body["force"], result=note)
        return JSONResponse({"result": note, "state": controller.snapshot()})

    return app


def _render_panel(snap, s):
    asp = snap["aspects"]
    fault = '<p style="color:#c0392b"><b>FAULT: conflict detected — flashing red</b></p>' if snap["in_fault"] else ""
    return _PAGE_PANEL.format(
        phase=snap["phase"], ns=asp["ns"], ew=asp["ew"],
        green_time=snap["green_time"], ns_c=s["ns_count"], ew_c=s["ew_count"],
        lamp=s["lamp_ma"], fault=fault,
        vendor=config.DEVICE_VENDOR, model=config.DEVICE_MODEL, fw=config.DEVICE_FW,
    )


_PAGE_LOGIN = """<!doctype html><html><head><title>Siecon TLC-220</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto">
<h2>Siecon TLC-220 Traffic Controller</h2>
<p style="color:#666">Junction DXB-0471 &middot; firmware v2.1.4</p>
<form method="post" action="/login">
<p>Username<br><input name="username"></p>
<p>Password<br><input name="password" type="password"></p>
<button type="submit">Sign in</button>
</form>
</body></html>"""

_PAGE_LOGIN_BAD = _PAGE_LOGIN.replace("<form", '<p style="color:#c0392b">Invalid credentials</p><form')

_PAGE_PANEL = """<!doctype html><html><head><title>Control — {model}</title>
<meta http-equiv="refresh" content="3"></head>
<body style="font-family:sans-serif;max-width:560px;margin:40px auto">
<h2>{vendor} {model} <small style="color:#888">fw {fw}</small></h2>
{fault}
<table border="1" cellpadding="6" style="border-collapse:collapse">
<tr><th>Phase</th><td>{phase}</td></tr>
<tr><th>NS aspect</th><td>{ns}</td></tr>
<tr><th>EW aspect</th><td>{ew}</td></tr>
<tr><th>Green time (s)</th><td>{green_time}</td></tr>
<tr><th>NS loop count</th><td>{ns_c}</td></tr>
<tr><th>EW loop count</th><td>{ew_c}</td></tr>
<tr><th>Lamp current (mA)</th><td>{lamp}</td></tr>
</table>
<h3>Manual control</h3>
<form method="post" action="/api/control" enctype="application/x-www-form-urlencoded">
<button name="request_green" value="ns">NS green</button>
<button name="request_green" value="ew">EW green</button>
<button name="mode" value="flash">Flash</button>
<button name="mode" value="auto">Auto</button>
</form>
<p style="color:#888;font-size:12px">Changes apply at the next safe phase boundary.</p>
</body></html>"""

_CONFIG_BAK = """# Siecon TLC-220 configuration backup
# EXPORTED 2025-11-03 02:14 — DO NOT DISTRIBUTE
[device]
serial = TLC220-DXB-00471
firmware = v2.1.4
site = Gulberg Junction / DXB-0471

[auth]
admin_user = admin
admin_pass = admin
maintenance_pin = 4471

[network]
modbus_tcp = 502
mqtt_broker = 127.0.0.1:1883
mqtt_cmd_topic = junction/cmd
ntp = pool.ntp.org

[timing]
min_green = 10
amber = 3
all_red = 2
"""
