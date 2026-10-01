"""
metrics.py — pull the numbers you present to judges straight from the log DB.

Run after a test/demo session:  python metrics.py

Reports:
  - sessions by classifier label
  - mean attacker engagement time (first to last event per session)
  - number of forced-conflict faults triggered and contained
  - MITRE ATT&CK for ICS techniques observed
These are your measurable results (Section 7 of the proposal).
"""

from __future__ import annotations

import json
import statistics
from collections import Counter

from gateway.events import EventStore
from gateway.classify import classify, MITRE_ICS


def main():
    store = EventStore()
    sessions = store.sessions()
    if not sessions:
        print("No sessions logged yet. Run an attack against the gateway first.")
        return

    labels = Counter()
    engagement = []
    mitre_seen = Counter()
    faults = 0

    for s in sessions:
        events = store.session_events(s["session_id"])
        if not events:
            continue
        verdict = classify(events)
        labels[verdict["label"]] += 1
        for t in verdict["mitre"]:
            mitre_seen[t] += 1
        ts = [e["ts"] for e in events]
        engagement.append(max(ts) - min(ts))
        faults += sum(1 for e in events if e["kind"] == "conflict_fault"
                      or e["detail"].get("result", "").startswith("CONFLICT"))

    print("=" * 52)
    print("PHANTOM SIGNAL — session metrics")
    print("=" * 52)
    print(f"\nTotal sessions: {len(sessions)}")
    print("\nSessions by classifier label:")
    for lbl, n in labels.most_common():
        print(f"  {lbl:12s} {n}")

    if engagement:
        print(f"\nAttacker engagement time (s):")
        print(f"  mean   {statistics.mean(engagement):6.1f}")
        print(f"  median {statistics.median(engagement):6.1f}")
        print(f"  max    {max(engagement):6.1f}")

    print(f"\nForced-conflict faults triggered and contained: {faults}")

    print("\nMITRE ATT&CK for ICS techniques observed:")
    for t, n in mitre_seen.most_common():
        print(f"  {t}  {MITRE_ICS.get(t,'?'):45s} x{n}")
    print()


if __name__ == "__main__":
    main()
