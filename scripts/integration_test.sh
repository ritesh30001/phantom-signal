#!/usr/bin/env bash
# End-to-end proof: start broker + gateway on non-privileged ports, run a full
# attack (recon -> login -> config.bak -> modbus write -> force conflict -> mqtt),
# then check the dashboard API classified the session. No root needed.
set -u
cd "$(dirname "$0")/.."

TMP=$(mktemp -d)
HMI=8081; DASH=8082; MB=5020; MQ=18831
GWPASS=gwsecret

# --- isolated mosquitto on a test port with the real ACL ---
cat > "$TMP/mosq.conf" <<EOF
listener $MQ 127.0.0.1
allow_anonymous true
acl_file $TMP/acl
password_file $TMP/pw
persistence false
user root
EOF
cp mosquitto/aclfile "$TMP/acl"
touch "$TMP/pw"; mosquitto_passwd -b "$TMP/pw" gateway "$GWPASS" >/dev/null 2>&1
chmod 644 "$TMP/pw" "$TMP/acl"
# 'user root' above keeps the throwaway test broker from dropping privileges and
# failing to read these temp files. On the real Pi, Mosquitto runs as its own
# user with files under /etc/mosquitto (see mosquitto/ in the repo) — do NOT use
# 'user root' there.
mosquitto -c "$TMP/mosq.conf" >"$TMP/mosq.log" 2>&1 &
MOSQ=$!
sleep 1

# --- gateway ---
PS_HMI_PORT=$HMI PS_DASH_PORT=$DASH PS_DASH_HOST=127.0.0.1 \
PS_MODBUS_PORT=$MB PS_MQTT_PORT=$MQ \
PS_MQTT_USER=gateway PS_MQTT_PASS=$GWPASS \
python -m gateway.app >"$TMP/gw.log" 2>&1 &
GW=$!
sleep 3

echo "=== recon (judge scans the HMI) ==="
curl -s "http://127.0.0.1:$HMI/" -A "Nmap Scripting Engine" -o /dev/null -w "  GET / -> %{http_code}\n"
curl -s "http://127.0.0.1:$HMI/api/status" -o /dev/null -w "  GET /api/status -> %{http_code}\n"

echo "=== break in (default creds + leaked backup) ==="
curl -s "http://127.0.0.1:$HMI/login" -d "username=admin&password=wrong" -o /dev/null -w "  bad login -> %{http_code}\n"
curl -s "http://127.0.0.1:$HMI/login" -d "username=admin&password=admin" -o /dev/null -w "  good login -> %{http_code}\n"
curl -s "http://127.0.0.1:$HMI/config.bak" -o /dev/null -w "  GET /config.bak -> %{http_code}\n"

echo "=== Modbus: set green time, request EW green ==="
python - <<PY
from pymodbus.client import ModbusTcpClient
c = ModbusTcpClient("127.0.0.1", port=$MB); c.connect()
c.write_register(3, 4)   # green_time = 4s (will be clamped)
c.write_register(2, 1)   # request EW green
print("  modbus writes sent")
c.close()
PY

echo "=== MQTT: force conflicting greens (the physical attack) ==="
mosquitto_pub -h 127.0.0.1 -p $MQ -t junction/cmd -m '{"force":{"ns":"G","ew":"G"}}'
sleep 1
echo "=== attacker tries to drive the ESP32 directly (must be DENIED by ACL) ==="
mosquitto_pub -h 127.0.0.1 -p $MQ -t junction/state -m '{"aspects":{"ns":"G","ew":"G"}}' 2>&1 \
  && echo "  publish to junction/state returned (check ACL denied it)" || echo "  denied"

sleep 2
echo "=== dashboard verdict ==="
curl -s "http://127.0.0.1:$DASH/api/sessions" | python -m json.tool | head -60

echo
echo "=== controller state (should be in fault after forced conflict) ==="
curl -s "http://127.0.0.1:$DASH/api/state" | python -m json.tool

kill $GW $MOSQ 2>/dev/null
echo
echo "logs in $TMP (gw.log, mosq.log)"
