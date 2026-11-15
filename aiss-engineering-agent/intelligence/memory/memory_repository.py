"""Intelligence memory repository — SQLite persistence.

Thread safety: threading.local() per-thread connections.
WAL mode, busy_timeout=5000ms, foreign_keys=ON on every connection.
Additive schema — Phase A tables never touched.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Generator


class DuplicateOperationError(ValueError):
    """Raised when save_execution() is called with an already-stored operation_id."""


class MemoryRepository:
    """SQLite repository using thread-local connections.

    Thread safety: each thread gets its own sqlite3.Connection via threading.local().
    WAL mode permits concurrent readers alongside one writer.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._local = threading.local()
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if not getattr(self._local, "conn", None):
            c = sqlite3.connect(str(self.db_path), check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=5000")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
        return self._local.conn

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        conn = self.conn
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def _init_db(self) -> None:
        """Create intel_ tables using a dedicated setup connection.

        Fast-path: if intel_executions already exists, skip DDL entirely.
        This prevents lock contention when multiple threads/processes each
        create a MemoryRepository pointing at the same already-initialised DB.
        """
        # Fast-path check — avoids taking a write lock when schema already exists
        try:
            conn_check = sqlite3.connect(str(self.db_path))
            row = conn_check.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='intel_executions'"
            ).fetchone()
            conn_check.close()
            if row is not None:
                return   # Tables already created — nothing to do
        except Exception:
            pass  # Fresh DB or unreadable — fall through to full init

        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS intel_executions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT UNIQUE NOT NULL,
                operation_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                status TEXT NOT NULL,
                confidence REAL DEFAULT 0.0,
                confidence_band TEXT DEFAULT '',
                top_hypothesis_id TEXT DEFAULT '',
                top_hypothesis_claim TEXT DEFAULT '',
                evidence_count INTEGER DEFAULT 0,
                has_contradictions INTEGER DEFAULT 0,
                total_duration_ms INTEGER DEFAULT 0,
                peak_memory_kb INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS intel_context_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                snapshot_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intel_reasoning_traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                trace_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intel_hypotheses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                hypothesis_id TEXT NOT NULL,
                claim TEXT NOT NULL,
                prior REAL DEFAULT 0.5,
                posterior REAL DEFAULT 0.5,
                status TEXT DEFAULT 'active',
                evidence_count INTEGER DEFAULT 0,
                contradiction_count INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS intel_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                description TEXT DEFAULT '',
                source TEXT DEFAULT '',
                source_type TEXT DEFAULT '',
                polarity TEXT DEFAULT 'neutral',
                raw_signal REAL DEFAULT 0.0,
                strength REAL DEFAULT 0.0,
                likelihood_ratio REAL DEFAULT 1.0,
                source_event_id TEXT DEFAULT '',
                causal_group_id TEXT DEFAULT '',
                timestamp TEXT DEFAULT '',
                provenance TEXT DEFAULT '{}',
                UNIQUE (operation_id, evidence_id)
            );

            CREATE TABLE IF NOT EXISTS intel_evidence_links (
                evidence_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                hypothesis_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                relevance REAL NOT NULL DEFAULT 1.0,
                PRIMARY KEY (evidence_id, operation_id, hypothesis_id)
            );

            CREATE INDEX IF NOT EXISTS idx_intel_exec_op
                ON intel_executions(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_exec_ts
                ON intel_executions(started_at);
            CREATE INDEX IF NOT EXISTS idx_intel_ctx_op
                ON intel_context_snapshots(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_trace_op
                ON intel_reasoning_traces(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_hyp_op
                ON intel_hypotheses(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_ev_op
                ON intel_evidence(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_evlink_op
                ON intel_evidence_links(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_evlink_hyp
                ON intel_evidence_links(hypothesis_id);
        """)
        conn.commit()
        conn.close()

    # ── Write ──────────────────────────────────────────────────────────

    def save_execution(
        self,
        operation_id: str,
        operation_type: str,
        status: str,
        confidence: float,
        confidence_band: str,
        top_hypothesis_id: str,
        top_hypothesis_claim: str,
        evidence_count: int,
        has_contradictions: bool,
        total_duration_ms: int,
        peak_memory_kb: int,
        started_at: str,
        completed_at: str,
    ) -> int:
        existing = self.conn.execute(
            "SELECT id FROM intel_executions WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()
        if existing:
            raise DuplicateOperationError(
                f"operation_id '{operation_id}' already exists."
            )
        try:
            with self._transaction() as conn:
                cur = conn.execute(
                    """INSERT INTO intel_executions
                       (operation_id, operation_type, started_at, completed_at, status,
                        confidence, confidence_band, top_hypothesis_id, top_hypothesis_claim,
                        evidence_count, has_contradictions, total_duration_ms, peak_memory_kb)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        operation_id, operation_type, started_at, completed_at, status,
                        confidence, confidence_band, top_hypothesis_id, top_hypothesis_claim,
                        evidence_count, int(has_contradictions), total_duration_ms, peak_memory_kb,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            # UNIQUE constraint violated under concurrent INSERT race
            raise DuplicateOperationError(
                f"operation_id '{operation_id}' already exists (concurrent insert)."
            ) from exc
        return cur.lastrowid

    def save_context_snapshot(self, operation_id: str, snapshot: dict[str, Any]) -> None:
        now = datetime.now(UTC).isoformat()
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO intel_context_snapshots (operation_id, timestamp, snapshot_json) "
                "VALUES (?, ?, ?)",
                (operation_id, now, json.dumps(snapshot, default=str)),
            )

    def save_reasoning_trace(self, operation_id: str, trace: list[str]) -> None:
        now = datetime.now(UTC).isoformat()
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO intel_reasoning_traces (operation_id, timestamp, trace_json) "
                "VALUES (?, ?, ?)",
                (operation_id, now, json.dumps(trace, default=str)),
            )

    def save_hypotheses(self, operation_id: str, hypotheses: list[dict[str, Any]]) -> None:
        with self._transaction() as conn:
            for h in hypotheses:
                conn.execute(
                    """INSERT INTO intel_hypotheses
                       (operation_id, hypothesis_id, claim, prior, posterior, status,
                        evidence_count, contradiction_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        operation_id,
                        h.get("hypothesis_id", ""),
                        h.get("claim", ""),
                        float(h.get("prior", 0.5)),
                        float(h.get("posterior", 0.5)),
                        h.get("status", "active"),
                        int(h.get("evidence_count", 0)),
                        int(h.get("contradiction_count", 0)),
                    ),
                )

    def save_evidence_items(
        self, operation_id: str, evidence_items: list[dict[str, Any]]
    ) -> None:
        with self._transaction() as conn:
            for ev in evidence_items:
                conn.execute(
                    """INSERT OR IGNORE INTO intel_evidence
                       (operation_id, evidence_id, description, source, source_type,
                        polarity, raw_signal, strength, likelihood_ratio,
                        source_event_id, causal_group_id, timestamp, provenance)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        operation_id,
                        ev.get("evidence_id", ""),
                        ev.get("description", ""),
                        ev.get("source", ""),
                        ev.get("source_type", ""),
                        ev.get("polarity", "neutral"),
                        float(ev.get("raw_signal", 0.0)),
                        float(ev.get("strength", 0.0)),
                        float(ev.get("likelihood_ratio", 1.0)),
                        ev.get("source_event_id", ""),
                        ev.get("causal_group_id", ""),
                        ev.get("timestamp", ""),
                        json.dumps(ev.get("provenance", {}), default=str),
                    ),
                )

    def save_evidence_links(
        self, operation_id: str, links: list[dict[str, Any]]
    ) -> None:
        with self._transaction() as conn:
            for lnk in links:
                conn.execute(
                    """INSERT OR REPLACE INTO intel_evidence_links
                       (evidence_id, operation_id, hypothesis_id, direction, relevance)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        lnk.get("evidence_id", ""),
                        operation_id,
                        lnk.get("hypothesis_id", ""),
                        lnk.get("direction", "neutral"),
                        float(lnk.get("relevance", 1.0)),
                    ),
                )

    # ── Read ───────────────────────────────────────────────────────────

    def get_execution(self, operation_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM intel_executions WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_recent_executions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_executions ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_reasoning_trace(self, operation_id: str) -> list[str]:
        row = self.conn.execute(
            "SELECT trace_json FROM intel_reasoning_traces "
            "WHERE operation_id = ? ORDER BY id DESC LIMIT 1",
            (operation_id,),
        ).fetchone()
        return json.loads(row["trace_json"]) if row else []

    def get_hypotheses(self, operation_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_hypotheses WHERE operation_id = ? ORDER BY posterior DESC",
            (operation_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_context_snapshot(self, operation_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT snapshot_json FROM intel_context_snapshots "
            "WHERE operation_id = ? ORDER BY id DESC LIMIT 1",
            (operation_id,),
        ).fetchone()
        return json.loads(row["snapshot_json"]) if row else None

    def get_evidence_items(self, operation_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_evidence WHERE operation_id = ? ORDER BY id",
            (operation_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_evidence_links(self, operation_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_evidence_links WHERE operation_id = ? ORDER BY hypothesis_id",
            (operation_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        """Close the calling thread's connection."""
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None
