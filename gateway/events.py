"""
events.py — one SQLite table, one JSON event schema, session tracking.

Every protocol writes events here via log_event(). Sessions are keyed by
source IP; a session is the window of activity from one IP with gaps < IDLE.
Standard library only.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phantom.db"
IDLE_SECONDS = 120   # a gap longer than this starts a new session for an IP

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    session_id TEXT,
    src_ip     TEXT,
    proto      TEXT,          -- modbus | http | mqtt | system
    kind       TEXT,          -- scan | login | read | write | force | fault | ...
    detail     TEXT           -- JSON blob
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    src_ip     TEXT,
    started    REAL,
    last_seen  REAL,
    label      TEXT,          -- classifier verdict, updated live
    mitre      TEXT           -- JSON list of ATT&CK for ICS technique ids
);
"""


class EventStore:
    def __init__(self, path: Path = DB_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._active: dict[str, str] = {}   # src_ip -> session_id
        self._last_seen: dict[str, float] = {}
        # subscribers for live dashboard (list of callables)
        self._subs: list = []

    # ---- session handling ----
    def _session_for(self, src_ip: str, now: float) -> str:
        last = self._last_seen.get(src_ip, 0.0)
        sid = self._active.get(src_ip)
        if sid is None or (now - last) > IDLE_SECONDS:
            sid = f"{src_ip}-{int(now)}"
            self._active[src_ip] = sid
            with self._lock:
                self._conn.execute(
                    "INSERT OR IGNORE INTO sessions(session_id, src_ip, started, last_seen, label, mitre)"
                    " VALUES(?,?,?,?,?,?)",
                    (sid, src_ip, now, now, "new", "[]"),
                )
                self._conn.commit()
        self._last_seen[src_ip] = now
        with self._lock:
            self._conn.execute("UPDATE sessions SET last_seen=? WHERE session_id=?", (now, sid))
            self._conn.commit()
        return sid

    # ---- write path ----
    def log_event(self, src_ip: str, proto: str, kind: str, **detail) -> dict:
        now = time.time()
        src_ip = src_ip or "local"
        sid = self._session_for(src_ip, now)
        evt = {
            "ts": now, "session_id": sid, "src_ip": src_ip,
            "proto": proto, "kind": kind, "detail": detail,
        }
        with self._lock:
            self._conn.execute(
                "INSERT INTO events(ts, session_id, src_ip, proto, kind, detail)"
                " VALUES(?,?,?,?,?,?)",
                (now, sid, src_ip, proto, kind, json.dumps(detail)),
            )
            self._conn.commit()
        for s in list(self._subs):
            try:
                s(evt)
            except Exception:
                pass
        return evt

    def set_label(self, session_id: str, label: str, mitre: Optional[list] = None):
        with self._lock:
            if mitre is not None:
                self._conn.execute(
                    "UPDATE sessions SET label=?, mitre=? WHERE session_id=?",
                    (label, json.dumps(mitre), session_id),
                )
            else:
                self._conn.execute(
                    "UPDATE sessions SET label=? WHERE session_id=?", (label, session_id)
                )
            self._conn.commit()

    # ---- read path (dashboard + metrics) ----
    def session_events(self, session_id: str) -> list:
        cur = self._conn.execute(
            "SELECT ts, proto, kind, detail FROM events WHERE session_id=? ORDER BY ts",
            (session_id,),
        )
        out = []
        for ts, proto, kind, detail in cur.fetchall():
            out.append({"ts": ts, "proto": proto, "kind": kind,
                        "detail": json.loads(detail)})
        return out

    def sessions(self) -> list:
        cur = self._conn.execute(
            "SELECT session_id, src_ip, started, last_seen, label, mitre"
            " FROM sessions ORDER BY started DESC"
        )
        rows = []
        for sid, ip, started, last, label, mitre in cur.fetchall():
            n = self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE session_id=?", (sid,)
            ).fetchone()[0]
            rows.append({
                "session_id": sid, "src_ip": ip, "started": started,
                "last_seen": last, "label": label,
                "mitre": json.loads(mitre), "event_count": n,
            })
        return rows

    def subscribe(self, fn):
        self._subs.append(fn)

    def unsubscribe(self, fn):
        if fn in self._subs:
            self._subs.remove(fn)
