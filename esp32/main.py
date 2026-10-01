"""
main.py — ESP32 physical twin (MicroPython).

The ESP32 holds NO control logic. It subscribes to junction/state over MQTT
and drives the LEDs to match whatever the gateway's controller decided.
This is what keeps the honeypot safe: the attacker can never reach the ESP32
directly (the broker ACL makes junction/state gateway-write-only), and even
if they could, the ESP32 just mirrors state.

Wiring (6 GPIOs, opposite approaches share a pin pair — N=S, E=W):
    NS_RED    -> GPIO 25        EW_RED    -> GPIO 32
    NS_AMBER  -> GPIO 26        EW_AMBER  -> GPIO 33
    NS_GREEN  -> GPIO 27        EW_GREEN  -> GPIO 14
Each pin drives two LEDs in parallel (through its own resistor per LED).

Flashing red: when in_fault, both reds blink at ~1 Hz locally.

Deps: umqtt.simple  (upip.install('umqtt.simple') or bundle it)
Set WIFI_SSID / WIFI_PASS / BROKER below for your isolated demo network.
"""

import time
import network
import ujson
from machine import Pin
from umqtt.simple import MQTTClient

WIFI_SSID = "phantom-demo"
WIFI_PASS = "changeme"
BROKER = "192.168.8.1"       # gateway/Pi IP on the isolated net
BROKER_PORT = 1883
TOPIC_STATE = b"junction/state"
CLIENT_ID = b"esp32-junction"

# LED pins
NS = {"R": Pin(25, Pin.OUT), "A": Pin(26, Pin.OUT), "G": Pin(27, Pin.OUT)}
EW = {"R": Pin(32, Pin.OUT), "A": Pin(33, Pin.OUT), "G": Pin(14, Pin.OUT)}

_fault = False
_last_blink = 0
_blink_on = False


def set_group(group, aspect):
    """aspect: 'R' | 'A' | 'G' | 'FR'. Light exactly one, or handle flash."""
    for k, pin in group.items():
        pin.value(0)
    if aspect in ("R", "A", "G"):
        group[aspect].value(1)
    # 'FR' handled by the blink loop


def apply_state(msg):
    global _fault
    try:
        state = ujson.loads(msg)
    except Exception:
        return
    _fault = bool(state.get("in_fault"))
    asp = state.get("aspects", {})
    ns = asp.get("ns", "R")
    ew = asp.get("ew", "R")
    if _fault:
        return  # blink loop owns the LEDs while in fault
    set_group(NS, ns)
    set_group(EW, ew)


def on_message(topic, msg):
    if topic == TOPIC_STATE:
        apply_state(msg)


def wifi_connect():
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)
    if not wlan.isconnected():
        wlan.connect(WIFI_SSID, WIFI_PASS)
        for _ in range(40):
            if wlan.isconnected():
                break
            time.sleep(0.5)
    print("wifi:", wlan.ifconfig())


def blink_tick():
    """Flashing red fail-safe, driven locally so it works even if MQTT drops."""
    global _last_blink, _blink_on
    now = time.ticks_ms()
    if time.ticks_diff(now, _last_blink) >= 500:
        _last_blink = now
        _blink_on = not _blink_on
        for g in (NS, EW):
            g["A"].value(0)
            g["G"].value(0)
            g["R"].value(1 if _blink_on else 0)


def main():
    wifi_connect()
    client = MQTTClient(CLIENT_ID, BROKER, port=BROKER_PORT, keepalive=30)
    client.set_callback(on_message)
    while True:
        try:
            client.connect()
            client.subscribe(TOPIC_STATE)
            print("connected to broker, subscribed")
            while True:
                client.check_msg()     # non-blocking
                if _fault:
                    blink_tick()
                time.sleep(0.05)
        except Exception as e:
            print("mqtt error, retrying:", e)
            time.sleep(2)


if __name__ == "__main__":
    main()
