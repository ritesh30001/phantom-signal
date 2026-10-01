"""
dashboard.py — defender dashboard on :8080 (admin interface ONLY).

Binds to 127.0.0.1 by default (config.DASH_HOST). Never expose this to the
attacker network — it reveals that the device is a honeypot. On the demo Pi,
reach it over SSH tunnel or the admin LAN port.

Live updates via Server-Sent Events. Re-classifies a session whenever a new
event lands in it, so labels and MITRE tags update in front of the judges.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from .classify import classify

_HTML = (Path(__file__).resolve().parent / "dashboard.html")


def build_dashboard(controller, sensors, store) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    queues: list[asyncio.Queue] = []

    def on_event(evt):
        # re-classify the affected session and push both to subscribers
        sid = evt.get("session_id")
        verdict = None
        if sid:
            verdict = classify(store.session_events(sid))
            store.set_label(sid, verdict["label"], verdict["mitre"])
        payload = {"event": evt, "verdict": verdict,
                   "state": controller.snapshot()}
        for q in list(queues):
            try:
                q.put_nowait(payload)
            except Exception:
                pass

    store.subscribe(on_event)

    @app.get("/", response_class=HTMLResponse)
    async def index():
        return HTMLResponse(_HTML.read_text())

    @app.get("/api/sessions")
    async def sessions():
        rows = store.sessions()
        # attach fresh verdict signals
        for r in rows:
            r["verdict"] = classify(store.session_events(r["session_id"]))
        return JSONResponse({"sessions": rows, "state": controller.snapshot()})

    @app.get("/api/session/{sid}")
    async def session(sid: str):
        return JSONResponse({
            "events": store.session_events(sid),
            "verdict": classify(store.session_events(sid)),
        })

    @app.get("/api/state")
    async def state():
        return JSONResponse({"state": controller.snapshot(), "sensors": sensors.read()})

    @app.get("/stream")
    async def stream(request: Request):
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        queues.append(q)

        async def gen():
            try:
                # prime with current state
                yield _sse({"state": controller.snapshot()})
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        item = await asyncio.wait_for(q.get(), timeout=5.0)
                        yield _sse(item)
                    except asyncio.TimeoutError:
                        yield _sse({"state": controller.snapshot(), "heartbeat": True})
            finally:
                if q in queues:
                    queues.remove(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    return app


def _sse(obj) -> str:
    return f"data: {json.dumps(obj)}\n\n"
