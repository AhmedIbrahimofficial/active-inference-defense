"""UDL shared SQLite store — tables used by multiple subsystems.

Each subsystem may also have its own tables, but cross-subsystem tables
(incidents, correlations, security state) live here.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SCHEMA = """
-- Security incidents (from TCE, correlated by USR)
CREATE TABLE IF NOT EXISTS udl_incidents (
    incident_id    TEXT PRIMARY KEY,
    state          TEXT NOT NULL DEFAULT 'detected',
    severity       TEXT NOT NULL DEFAULT 'low',
    description    TEXT NOT NULL DEFAULT '',
    source_subsystem TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    metadata       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ui_state ON udl_incidents(state);
CREATE INDEX IF NOT EXISTS idx_ui_severity ON udl_incidents(severity);

-- Incident correlations (USR links related incidents)
CREATE TABLE IF NOT EXISTS udl_incident_correlations (
    correlation_id TEXT PRIMARY KEY,
    incident_ids   TEXT NOT NULL DEFAULT '[]',  -- JSON array
    combined_risk  TEXT NOT NULL DEFAULT 'low',
    created_at     TEXT NOT NULL,
    metadata       TEXT NOT NULL DEFAULT '{}'
);

-- Security state snapshots
CREATE TABLE IF NOT EXISTS udl_security_state (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    posture        TEXT NOT NULL DEFAULT 'unknown',
    risk_level     TEXT NOT NULL DEFAULT 'low',
    active_incidents INTEGER NOT NULL DEFAULT 0,
    active_subsystems TEXT NOT NULL DEFAULT '[]',  -- JSON array
    subsystem_health TEXT NOT NULL DEFAULT '{}',   -- JSON dict
    timestamp      TEXT NOT NULL,
    sse_published  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ss_ts ON udl_security_state(timestamp DESC);

-- Response workflows
CREATE TABLE IF NOT EXISTS udl_response_workflows (
    workflow_id    TEXT PRIMARY KEY,
    incident_id     TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'initiated',
    actions         TEXT NOT NULL DEFAULT '[]',  -- JSON array of action dicts
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    metadata        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_rw_state ON udl_response_workflows(state);

-- Module health records
CREATE TABLE IF NOT EXISTS udl_module_health (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    subsystem_id     TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'unknown',
    sse_integration  TEXT NOT NULL DEFAULT 'unknown',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_check       TEXT NOT NULL,
    details          TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_mh_sub ON udl_module_health(subsystem_id);

-- Emergency stop state
CREATE TABLE IF NOT EXISTS udl_emergency_stop (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    active      INTEGER NOT NULL DEFAULT 0,
    activated_at TEXT,
    deactivated_at TEXT
);
INSERT OR IGNORE INTO udl_emergency_stop (id, active) VALUES (1, 0);
"""


class UDLStore:
    """Shared SQLite store for cross-subsystem UDL data.

    Thread-safe: all SQLite access is serialised with an RLock so concurrent
    callers (USR, ATAE, TCE, API routes) cannot interleave read-modify-write
    cycles on the shared connection.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is None:
                self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
                self._conn.row_factory = sqlite3.Row
                self._conn.execute("PRAGMA journal_mode=WAL")
            return self._conn

    def _init_db(self) -> None:
        with self._lock:
            self.conn.executescript(_SCHEMA)
            self.conn.commit()

    # ── Emergency stop ────────────────────────────────────────────────

    def is_emergency_stop_active(self) -> bool:
        with self._lock:
            row = self.conn.execute("SELECT active FROM udl_emergency_stop WHERE id=1").fetchone()
        return bool(row and row["active"])

    def set_emergency_stop(self, active: bool) -> None:
        now = datetime.now(UTC).isoformat()
        with self._lock:
            if active:
                self.conn.execute(
                    "UPDATE udl_emergency_stop SET active=1, activated_at=? WHERE id=1",
                    (now,),
                )
            else:
                self.conn.execute(
                    "UPDATE udl_emergency_stop SET active=0, deactivated_at=? WHERE id=1",
                    (now,),
                )
            self.conn.commit()

    # ── Incidents ─────────────────────────────────────────────────────

    def create_incident(
        self,
        description: str,
        severity: str = "low",
        source_subsystem: str = "",
        correlation_id: str = "",
    ) -> str:
        import uuid
        inc_id = str(uuid.uuid4())
        now = datetime.now(UTC).isoformat()
        with self._lock:
            self.conn.execute(
                """INSERT INTO udl_incidents
                   (incident_id, state, severity, description, source_subsystem,
                    correlation_id, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (inc_id, "detected", severity, description, source_subsystem,
                 correlation_id, now, now),
            )
            self.conn.commit()
        return inc_id

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM udl_incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
        if row:
            entry = dict(row)
            entry["metadata"] = json.loads(entry.get("metadata") or "{}")
            return entry
        return None

    def get_incidents(self, state: str = "", limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if state:
                rows = self.conn.execute(
                    "SELECT * FROM udl_incidents WHERE state=? ORDER BY created_at DESC LIMIT ?",
                    (state, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM udl_incidents ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["metadata"] = json.loads(entry.get("metadata") or "{}")
            results.append(entry)
        return results

    def update_incident_state(self, incident_id: str, new_state: str) -> None:
        now = datetime.now(UTC).isoformat()
        with self._lock:
            self.conn.execute(
                "UPDATE udl_incidents SET state=?, updated_at=? WHERE incident_id=?",
                (new_state, now, incident_id),
            )
            self.conn.commit()

    # ── Security state ────────────────────────────────────────────────

    def save_security_state(
        self,
        posture: str,
        risk_level: str,
        active_incidents: int,
        active_subsystems: list[str],
        subsystem_health: dict[str, str],
        sse_published: bool = False,
    ) -> int:
        now = datetime.now(UTC).isoformat()
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO udl_security_state
                   (posture, risk_level, active_incidents, active_subsystems,
                    subsystem_health, timestamp, sse_published)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    posture, risk_level, active_incidents,
                    json.dumps(active_subsystems),
                    json.dumps(subsystem_health),
                    now,
                    int(sse_published),
                ),
            )
            self.conn.commit()
            return cur.lastrowid

    def get_latest_security_state(self) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM udl_security_state ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
        if row:
            entry = dict(row)
            entry["active_subsystems"] = json.loads(entry.get("active_subsystems") or "[]")
            entry["subsystem_health"] = json.loads(entry.get("subsystem_health") or "{}")
            return entry
        return None

    def mark_security_state_published(self, row_id: int) -> None:
        """Mark a SecurityState as published via SSE."""
        with self._lock:
            self.conn.execute(
                "UPDATE udl_security_state SET sse_published=1 WHERE id=?",
                (row_id,),
            )
            self.conn.commit()

    # ── Module health ────────────────────────────────────────────────

    def save_module_health(
        self,
        subsystem_id: str,
        status: str,
        sse_integration: str = "unknown",
        consecutive_failures: int = 0,
        details: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        with self._lock:
            self.conn.execute(
                """INSERT INTO udl_module_health
                   (subsystem_id, status, sse_integration, consecutive_failures,
                    last_check, details)
                   VALUES (?,?,?,?,?,?)""",
                (
                    subsystem_id, status, sse_integration, consecutive_failures,
                    now, json.dumps(details or {}),
                ),
            )
            self.conn.commit()

    def get_module_health(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                """SELECT * FROM udl_module_health
                   WHERE id IN (
                       SELECT MAX(id) FROM udl_module_health GROUP BY subsystem_id
                   )
                   ORDER BY subsystem_id"""
            ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["details"] = json.loads(entry.get("details") or "{}")
            results.append(entry)
        return results

    def close(self) -> None:
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None
