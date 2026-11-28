"""Twin-specific SQLite event store for the Digital Twin (Module 1).

Stores structured TwinEvent records in the shared aiss_engineering.db.
Uses the existing SQLite connection pattern from the rest of the agent.

Security:
  - All SQL uses parameterised queries (no f-string interpolation into SQL).
  - Event descriptions are truncated before storage to prevent log-bloat.
  - No sensitive source code or secrets are stored in event payloads.
  - Pagination is enforced (max 500 per request).

Schema (table: twin_events):
  id TEXT PRIMARY KEY
  event_type TEXT NOT NULL
  component_id TEXT
  severity TEXT NOT NULL
  description TEXT NOT NULL
  timestamp TEXT NOT NULL
  evidence_json TEXT NOT NULL   -- JSON array
  metadata_json TEXT NOT NULL   -- JSON object
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from digital_twin.models import TwinEvent

_MAX_DESCRIPTION_LEN = 1_000
_MAX_LIMIT = 500
_SCHEMA = """
CREATE TABLE IF NOT EXISTS twin_events (
    id            TEXT PRIMARY KEY,
    event_type    TEXT NOT NULL,
    component_id  TEXT,
    severity      TEXT NOT NULL,
    description   TEXT NOT NULL,
    timestamp     TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_twin_events_ts         ON twin_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_twin_events_component  ON twin_events (component_id);
CREATE INDEX IF NOT EXISTS idx_twin_events_type       ON twin_events (event_type);
"""


class EventStore:
    """Append-only event log for Digital Twin events.

    Parameters
    ----------
    db_path:
        Path to the SQLite database file.  Defaults to the shared
        aiss_engineering.db used by the rest of the agent.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        if db_path is None:
            from config import config
            db_path = config.db_path
        self._db_path = db_path
        self._init_schema()

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # ── Write ──────────────────────────────────────────────────────────────────

    def append(self, event: TwinEvent) -> None:
        """Persist a TwinEvent.  Duplicate IDs are ignored (INSERT OR IGNORE)."""
        description = event.description[:_MAX_DESCRIPTION_LEN]
        evidence_json = json.dumps(
            [e.model_dump(mode="json") for e in event.evidence],
            default=str,
        )
        metadata_json = json.dumps(event.metadata, default=str)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO twin_events
                    (id, event_type, component_id, severity, description,
                     timestamp, evidence_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.event_type,
                    event.component_id,
                    event.severity,
                    description,
                    event.timestamp.isoformat(),
                    evidence_json,
                    metadata_json,
                ),
            )

    def append_many(self, events: list[TwinEvent]) -> None:
        """Bulk-append events in a single transaction."""
        rows = []
        for event in events:
            rows.append((
                event.id,
                event.event_type,
                event.component_id,
                event.severity,
                event.description[:_MAX_DESCRIPTION_LEN],
                event.timestamp.isoformat(),
                json.dumps([e.model_dump(mode="json") for e in event.evidence], default=str),
                json.dumps(event.metadata, default=str),
            ))
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO twin_events
                    (id, event_type, component_id, severity, description,
                     timestamp, evidence_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    # ── Read ───────────────────────────────────────────────────────────────────

    def recent(
        self,
        limit: int = 100,
        component_id: str | None = None,
        event_type: str | None = None,
        severity: str | None = None,
        since: datetime | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return recent events, newest first.  All filters are optional."""
        limit = max(1, min(limit, _MAX_LIMIT))
        offset = max(0, offset)

        where_clauses: list[str] = []
        params: list[Any] = []

        if component_id is not None:
            where_clauses.append("component_id = ?")
            params.append(component_id)
        if event_type is not None:
            where_clauses.append("event_type = ?")
            params.append(event_type)
        if severity is not None:
            where_clauses.append("severity = ?")
            params.append(severity)
        if since is not None:
            where_clauses.append("timestamp >= ?")
            params.append(since.isoformat())

        where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        params.extend([limit, offset])

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, event_type, component_id, severity, description,
                       timestamp, evidence_json, metadata_json
                FROM twin_events
                {where}
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()

        return [self._row_to_dict(r) for r in rows]

    def latest_rowid(self) -> int:
        """Return the insertion cursor of the newest event."""
        with self._connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM twin_events").fetchone()
        return int(row[0]) if row else 0

    def after(
        self,
        rowid: int,
        limit: int = 200,
        event_types: tuple[str, ...] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return events inserted after *rowid* in insertion order."""
        limit = max(1, min(limit, _MAX_LIMIT))
        params: list[Any] = [max(0, rowid)]
        where = "rowid > ?"
        if event_types:
            placeholders = ",".join("?" for _ in event_types)
            where += f" AND event_type IN ({placeholders})"
            params.extend(event_types)
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT rowid, id, event_type, component_id, severity, description,
                       timestamp, evidence_json, metadata_json
                FROM twin_events
                WHERE {where}
                ORDER BY rowid ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
            if len(rows) < limit:
                latest = conn.execute(
                    "SELECT COALESCE(MAX(rowid), ?) FROM twin_events",
                    (max(0, rowid),),
                ).fetchone()
                next_rowid = int(latest[0]) if latest else max(0, rowid)
            else:
                next_rowid = max(int(row["rowid"]) for row in rows)
        return [self._row_to_dict(row) for row in rows], next_rowid

    def count(self, component_id: str | None = None) -> int:
        where = "WHERE component_id = ?" if component_id else ""
        params = [component_id] if component_id else []
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) FROM twin_events {where}", params
            ).fetchone()
        return row[0] if row else 0

    # ── Retention ──────────────────────────────────────────────────────────────

    def prune(self, keep_latest: int = 10_000) -> int:
        """Delete the oldest events beyond *keep_latest*.  Returns rows deleted."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM twin_events
                WHERE id NOT IN (
                    SELECT id FROM twin_events
                    ORDER BY timestamp DESC, rowid DESC
                    LIMIT ?
                )
                """,
                (keep_latest,),
            )
            return cur.rowcount

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d.pop("rowid", None)
        for col in ("evidence_json", "metadata_json"):
            raw = d.pop(col, None)
            key = col.replace("_json", "")
            try:
                d[key] = json.loads(raw) if raw else []
            except (json.JSONDecodeError, TypeError):
                d[key] = []
        return d
