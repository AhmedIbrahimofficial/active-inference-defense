"""SQLite-backed engineering memory.

Stores scan results, test results, and health reports so the agent can
track the repository state over time and compare scans.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from config import config
from reporting.health_reporter import HealthReport


class EngineeringMemory:
    """Persistent engineering memory store."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or config.db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS memory_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                data TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS health_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                report_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS test_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                overall_status TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memory_timestamp
                ON memory_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_health_timestamp
                ON health_snapshots(timestamp);
            """
        )
        conn.commit()
        conn.close()

    # ── Memory events ──────────────────────────────────────────────────

    def record_event(self, event_type: str, data: dict[str, Any]) -> None:
        """Record an engineering event in memory."""
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            "INSERT INTO memory_events (event_type, timestamp, data) VALUES (?, ?, ?)",
            (event_type, now, json.dumps(data, default=str)),
        )
        self.conn.commit()

    def get_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Get recent engineering events."""
        rows = self.conn.execute(
            "SELECT * FROM memory_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        results = []
        for r in rows:
            entry = dict(r)
            entry["data"] = json.loads(entry["data"])
            results.append(entry)
        return results

    # ── Health snapshots ───────────────────────────────────────────────

    def save_health_report(self, report: HealthReport) -> int:
        """Save a health report snapshot."""
        now = report.scanned_at.isoformat()
        cur = self.conn.execute(
            "INSERT INTO health_snapshots (timestamp, report_json) VALUES (?, ?)",
            (now, report.model_dump_json()),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_latest_health_report(self) -> dict[str, Any] | None:
        """Get the most recent health report."""
        row = self.conn.execute(
            "SELECT * FROM health_snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row:
            return json.loads(row["report_json"])
        return None

    def get_health_history(self, limit: int = 10) -> list[dict[str, Any]]:
        """Get a history of health reports."""
        rows = self.conn.execute(
            "SELECT * FROM health_snapshots ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [json.loads(r["report_json"]) for r in rows]

    # ── Test runs ──────────────────────────────────────────────────────

    def save_test_run(self, summary_json: str, overall_status: str) -> int:
        """Save a test run summary."""
        now = datetime.now(UTC).isoformat()
        cur = self.conn.execute(
            "INSERT INTO test_runs (timestamp, summary_json, overall_status) VALUES (?, ?, ?)",
            (now, summary_json, overall_status),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_test_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        """Get recent test run summaries."""
        rows = self.conn.execute(
            "SELECT * FROM test_runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        results = []
        for r in rows:
            entry = {"id": r["id"], "timestamp": r["timestamp"], "overall_status": r["overall_status"]}
            entry["summary"] = json.loads(r["summary_json"])
            results.append(entry)
        return results

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
