"""
mqtt_bridge.py — MQTT attack surface + the link to the ESP32.

- Subscribes to junction/cmd (anon-writable bait). Attacker commands here
  are routed through controller.submit(), same as every other surface.
- Publishes junction/state so the ESP32 can mirror the lights. The Mosquitto
  ACL (mosquitto/aclfile) must make junction/state gateway-write-only, so an
  attacker cannot publish straight to the ESP32 and bypass the conflict monitor.

Command payload (JSON) on junction/cmd, e.g.:
    {"mode":"flash"}
    {"request_green":"ew"}
    {"green_time":4}
    {"force":{"ns":"G","ew":"G"}}
"""

from __future__ import annotations

import asyncio
import json

import aiomqtt

from . import config
from .controller import Controller, Command


async def _handle_cmd(payload: str, controller: Controller, store):
    ip = "mqtt-peer"
    try:
        msg = json.loads(payload)
    except json.JSONDecodeError:
        store.log_event(ip, "mqtt", "bad_payload", raw=payload[:200])
        return
    if "mode" in msg:
        r = controller.submit(Command(kind="set_mode", value=msg["mode"], source="mqtt"))
        store.log_event(ip, "mqtt", "set_mode", value=msg["mode"], result=r["note"])
    if "request_green" in msg:
        r = controller.submit(Command(kind="request_green", value=msg["request_green"], source="mqtt"))
        store.log_event(ip, "mqtt", "write", request=msg["request_green"], result=r["note"])
    if "green_time" in msg:
        r = controller.submit(Command(kind="set_green_time", value=msg["green_time"], source="mqtt"))
        store.log_event(ip, "mqtt", "green_time_set", value=msg["green_time"], result=r["note"])
    if "force" in msg:
        r = controller.submit(Command(kind="force", value=msg["force"], source="mqtt"))
        store.log_event(ip, "mqtt", "force", forced=msg["force"], result=r["note"])


async def run_mqtt(controller: Controller, sensors, store):
    store.log_event("local", "system", "service_up", service="mqtt_bridge",
                    broker=f"{config.MQTT_HOST}:{config.MQTT_PORT}")
    while True:
        try:
            async with aiomqtt.Client(config.MQTT_HOST, config.MQTT_PORT,
                                       username=config.MQTT_USER,
                                       password=config.MQTT_PASS) as client:
                await client.subscribe(config.TOPIC_CMD)
                # state publisher runs alongside the command listener
                pub = asyncio.create_task(_publish_state(client, controller, sensors))
                try:
                    async for message in client.messages:
                        await _handle_cmd(message.payload.decode(errors="replace"),
                                          controller, store)
                finally:
                    pub.cancel()
        except Exception as e:
            store.log_event("local", "system", "mqtt_reconnect", error=str(e)[:200])
            await asyncio.sleep(2.0)


async def _publish_state(client, controller: Controller, sensors):
    while True:
        snap = controller.snapshot()
        s = sensors.read()
        state = {
            "phase": snap["phase"],
            "aspects": snap["aspects"],
            "in_fault": snap["in_fault"],
            "sensors": s,
        }
        # retained so the ESP32 gets current state immediately on connect
        await client.publish(config.TOPIC_STATE, json.dumps(state), retain=True)
        await client.publish(config.TOPIC_TELEMETRY, json.dumps(s))
        await asyncio.sleep(0.5)
