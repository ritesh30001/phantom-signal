#!/usr/bin/env bash
# nftables.sh — the honeywall. Run on the gateway (Pi/laptop).
#
# Rule: attackers may reach ONLY the three honeypot services inbound.
# The honeypot may make NO outbound connections (default-deny egress), so it
# can never be used to attack anything else (deception goal: containment).
#
# This is the single most important safety control. Run it before any demo.
# Requires root:  sudo bash scripts/nftables.sh
set -euo pipefail

# the interface facing the attacker/demo network — EDIT to match your Pi
ATTACK_IF="${ATTACK_IF:-wlan0}"
# the admin interface you use for SSH + the dashboard (keep this reachable)
ADMIN_IF="${ADMIN_IF:-eth0}"

nft flush ruleset

nft add table inet phantom

# ---------- inbound ----------
nft add chain inet phantom input '{ type filter hook input priority 0 ; policy drop ; }'
nft add rule inet phantom input ct state established,related accept
nft add rule inet phantom input iif lo accept
# admin side: allow SSH + dashboard only from the admin interface
nft add rule inet phantom input iifname "$ADMIN_IF" tcp dport { 22, 8080 } accept
# attacker side: ONLY the three honeypot services
nft add rule inet phantom input iifname "$ATTACK_IF" tcp dport { 80, 502, 1883 } accept
# everything else inbound is dropped by policy

# ---------- outbound (the containment rule) ----------
nft add chain inet phantom output '{ type filter hook output priority 0 ; policy drop ; }'
nft add rule inet phantom output ct state established,related accept
nft add rule inet phantom output oif lo accept
# allow replies to the admin interface (so you can SSH in and see the dashboard)
nft add rule inet phantom output oifname "$ADMIN_IF" tcp sport { 22, 8080 } accept
# NO new outbound on the attacker interface. The honeypot cannot phone home,
# scan, pivot, or exfiltrate. This is what makes engaging the attacker safe.

echo "Honeywall active:"
echo "  inbound  (attacker $ATTACK_IF): tcp 80, 502, 1883 only"
echo "  inbound  (admin $ADMIN_IF):     tcp 22, 8080"
echo "  outbound: default DROP (no egress from the honeypot)"
nft list ruleset
