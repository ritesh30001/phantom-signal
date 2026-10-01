# Phantom Signal

A physics-aware, deceptive honeypot for critical infrastructure — built for
Cyberthorn'26 (Cybersecurity & Critical Infrastructure Protection).

It emulates a real traffic-light junction controller. Attackers can scan it,
log into its web HMI with "leaked" default creds, and send commands over
**Modbus TCP** and **MQTT**. Every command is routed through one controller
that enforces real traffic-light physics, so the attacker gets believable
responses while a single safe state machine makes sure the junction can never
actually enter a dangerous state. Everything is logged, classified, and shown
on a live defender dashboard. A real ESP32 + LEDs mirror the state so judges
see the physical effect.

## Why it's safe to run

- The ESP32 holds no logic; it only shows the state the gateway computes.
- The broker ACL makes `junction/state` gateway-write-only, so an attacker
  can't drive the lights directly and bypass the conflict monitor.
- `scripts/nftables.sh` gives the honeypot **zero outbound network** — it can
  never scan, pivot, or phone home. Run it before every demo.
- Keep it on an **isolated network**. Never expose it to campus/public
  internet. (This is also a legal requirement — see the proposal's ethics note.)

## Architecture

```
attacker ─► honeywall (nftables: allow 80/502/1883 in, drop all egress)
             │
             ▼
        gateway  (one Python asyncio process)
        ├─ controller.py   state machine + physics (ONLY state mutator)
        ├─ sensors.py      noisy, inertial loop counts / lamp current
        ├─ modbus_server.py  Modbus TCP :502
        ├─ hmi.py          web HMI :80  (login, /config.bak bait, jitter)
        ├─ mqtt_bridge.py  junction/cmd in, junction/state out
        ├─ events.py       SQLite log + session tracking
        ├─ classify.py     scanner/bruteforce/bot/human/ics_aware + MITRE ICS
        └─ dashboard.py    defender view :8080 (localhost / admin only)
             │  junction/state (ACL: gateway-write-only)
             ▼
        ESP32 (MicroPython) ─► 6 GPIOs ─► 12 LEDs on a junction model
```

The physics rules (the innovation claim) live in `controller.py`:
real green/amber/all-red timings, a conflict monitor that drops to flashing
red, deferred phase changes, reply jitter, and sensors that never jump.

## Quick start (one machine, no hardware)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
apt-get install -y mosquitto mosquitto-clients   # or: docker compose up -d

# 1) prove the physics core
python -m gateway.selftest

# 2) prove the whole chain end-to-end (starts a throwaway broker + gateway,
#    runs a full attack, prints the dashboard verdict)
bash scripts/integration_test.sh
```

## Running it for real (Pi + ESP32)

```bash
# broker
docker compose up -d        # or configure native mosquitto (see mosquitto/)
#   generate the gateway password once (see docker-compose.yml comments)

# honeywall — do this before the demo
sudo ATTACK_IF=wlan0 ADMIN_IF=eth0 bash scripts/nftables.sh

# gateway (port 80/502 need root)
sudo PS_MQTT_USER=gateway PS_MQTT_PASS=<pass> python -m gateway.app

# dashboard: http://127.0.0.1:8080  (reach over SSH tunnel / admin LAN)
```

Flash `esp32/main.py` to an ESP32 (MicroPython + `umqtt.simple`), set the
Wi-Fi/broker constants at the top, and wire 6 GPIOs to R/A/G pairs for NS and EW.

## Demo + metrics

```bash
./scripts/attack_demo.sh <gateway-ip>   # the 5-minute judge attack
python metrics.py                        # numbers for your presentation
```

Measurable results to present: sessions by classifier label, mean attacker
engagement time, forced-conflict faults triggered and contained, and the MITRE
ATT&CK for ICS techniques observed.

## Register map (Modbus)

| Reg | R/W | Meaning |
| --- | --- | --- |
| HR0 | w | mode: 0 auto / 1 manual / 2 flash |
| HR1 | w | NS command: 1 = request green |
| HR2 | w | EW command: 1 = request green |
| HR3 | w | green time (s), clamped to [10,120] |
| HR4 | w | force NS aspect: 0 R / 1 A / 2 G |
| HR5 | w | force EW aspect (both G = conflict → flashing red) |
| IR0 | r | phase code |
| IR1/IR2 | r | NS / EW aspect |
| IR3/IR4 | r | NS / EW loop counts |
| IR5 | r | lamp current (mA) |
| IR6 | r | in_fault (0/1) |

## Note on dependencies

`pymodbus` is pinned to `3.6.9`. The 3.15+ datastore rewrite breaks the
custom-datablock hook this project relies on; don't bump it without reworking
`gateway/modbus_server.py`.
