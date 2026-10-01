"""config.py — one place for the knobs."""

import os

# bind addresses / ports
HMI_HOST = os.getenv("PS_HMI_HOST", "0.0.0.0")
HMI_PORT = int(os.getenv("PS_HMI_PORT", "80"))        # web HMI (attack surface)
DASH_HOST = os.getenv("PS_DASH_HOST", "127.0.0.1")    # dashboard: admin side only!
DASH_PORT = int(os.getenv("PS_DASH_PORT", "8080"))
MODBUS_HOST = os.getenv("PS_MODBUS_HOST", "0.0.0.0")
MODBUS_PORT = int(os.getenv("PS_MODBUS_PORT", "502"))
MQTT_HOST = os.getenv("PS_MQTT_HOST", "127.0.0.1")    # local Mosquitto
MQTT_PORT = int(os.getenv("PS_MQTT_PORT", "1883"))
MQTT_USER = os.getenv("PS_MQTT_USER", "") or None     # gateway creds (owns junction/state)
MQTT_PASS = os.getenv("PS_MQTT_PASS", "") or None

# believable fake identity (deception rule 6)
DEVICE_VENDOR = "Siecon"
DEVICE_MODEL = "TLC-220"
DEVICE_FW = "v2.1.4"
DEVICE_SERIAL = "TLC220-DXB-00471"
HTTP_SERVER_BANNER = "lighttpd/1.4.35"   # a plausibly old build

# bait creds (intentionally weak — this is a decoy you own)
BAIT_USER = os.getenv("PS_BAIT_USER", "admin")
BAIT_PASS = os.getenv("PS_BAIT_PASS", "admin")

# reply jitter band, seconds (deception rule 3)
JITTER_MIN = 0.040
JITTER_MAX = 0.120

# controller tick rate
TICK_HZ = 10

# MQTT topics
TOPIC_STATE = "junction/state"   # gateway -> ESP32 (gateway-write only via ACL)
TOPIC_CMD = "junction/cmd"       # attacker -> gateway (anon-writable bait)
TOPIC_TELEMETRY = "junction/telemetry"
