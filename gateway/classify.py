"""
classify.py — rule-based attacker classifier + ATT&CK for ICS tagging.

This is the primary classifier you present to judges. ML is a stretch goal;
label each session from its own event stream so the verdict is explainable.

Labels:
    scanner    — port/service probing, little or no auth, broad and fast
    bruteforce — many login attempts
    bot        — fast, regular inter-event timing, scripted
    human      — irregular timing, explores HMI, downloads bait
    ics_aware  — speaks Modbus/MQTT meaningfully, writes registers, forces state

Also returns MITRE ATT&CK for ICS technique ids observed. These are labels
for defender reporting, not instructions — they describe what was seen.
"""

from __future__ import annotations

import statistics

# ATT&CK for ICS techniques we can actually observe in this honeypot.
MITRE_ICS = {
    "T0846": "Remote System Discovery (scanning)",
    "T0859": "Valid Accounts (default creds reused)",
    "T0812": "Default Credentials",
    "T0855": "Unauthorized Command Message (Modbus/MQTT write)",
    "T0836": "Modify Parameter (green-time / setpoint change)",
    "T0831": "Manipulation of Control (forced phase / conflict)",
    "T0882": "Theft of Operational Information (config.bak download)",
}


def _timing_regularity(timestamps: list) -> float:
    """Low stdev/mean of inter-event gaps => scripted. Returns coefficient of variation."""
    if len(timestamps) < 3:
        return 1.0
    gaps = [b - a for a, b in zip(timestamps, timestamps[1:]) if b > a]
    gaps = [g for g in gaps if g > 0]
    if len(gaps) < 2:
        return 1.0
    m = statistics.mean(gaps)
    if m == 0:
        return 0.0
    return statistics.pstdev(gaps) / m


def classify(events: list) -> dict:
    """events: list of {ts, proto, kind, detail} for one session."""
    protos = [e["proto"] for e in events]
    kinds = [e["kind"] for e in events]
    ts = [e["ts"] for e in events]

    n = len(events)
    logins = kinds.count("login")
    login_fail = sum(1 for e in events if e["kind"] == "login" and not e["detail"].get("ok"))
    writes = sum(1 for k in kinds if k in ("write", "force", "set_mode", "green_time_set"))
    forces = kinds.count("force")
    ics_msgs = sum(1 for p in protos if p in ("modbus", "mqtt"))
    scans = kinds.count("scan") + sum(1 for e in events if e["detail"].get("scanner"))
    bait = sum(1 for e in events if e["kind"] == "read" and "config.bak" in str(e["detail"].get("path", "")))

    mitre = set()
    if scans:
        mitre.add("T0846")
    if logins:
        mitre.add("T0859"); mitre.add("T0812")
    if ics_msgs and writes:
        mitre.add("T0855")
    if any(e["kind"] == "green_time_set" for e in events):
        mitre.add("T0836")
    if forces:
        mitre.add("T0831")
    if bait:
        mitre.add("T0882")

    cv = _timing_regularity(ts)
    scripted = cv < 0.35 and n >= 4   # very regular timing

    # precedence: most specific / most dangerous first
    if forces or (ics_msgs and writes):
        label = "ics_aware"
    elif login_fail >= 4:
        label = "bruteforce"
    elif scans and logins == 0 and writes == 0:
        label = "scanner"
    elif scripted:
        label = "bot"
    elif n > 0:
        label = "human"
    else:
        label = "new"

    return {
        "label": label,
        "mitre": sorted(mitre),
        "mitre_named": {t: MITRE_ICS[t] for t in sorted(mitre)},
        "signals": {
            "events": n, "logins": logins, "login_fail": login_fail,
            "writes": writes, "forces": forces, "ics_msgs": ics_msgs,
            "scans": scans, "bait_downloads": bait,
            "timing_cv": round(cv, 2), "scripted": scripted,
        },
    }
