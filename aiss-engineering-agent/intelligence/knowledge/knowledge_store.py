"""Knowledge store — SQLite persistence for knowledge graph snapshots.

Stores snapshots (not the full graph) to avoid re-ingesting large repos
on every operation. The full graph is held in memory during an operation.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class KnowledgeStore:
    """Persists knowledge graph snapshots in the intel_ table namespace."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        """Create intel_knowledge_snapshots table (non-destructive)."""
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS intel_knowledge_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                node_count INTEGER DEFAULT 0,
                edge_count INTEGER DEFAULT 0,
                snapshot_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_intel_ks_op
                ON intel_knowledge_snapshots(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_ks_ts
                ON intel_knowledge_snapshots(timestamp);
            """
        )
        conn.commit()
        conn.close()

    def save_snapshot(self, operation_id: str, snapshot: Any) -> int:
        """Persist a KnowledgeSnapshot."""
        now = datetime.now(UTC).isoformat()
        snap_dict = snapshot.to_dict() if hasattr(snapshot, "to_dict") else dict(snapshot)
        cur = self.conn.execute(
            """INSERT INTO intel_knowledge_snapshots
               (operation_id, timestamp, node_count, edge_count, snapshot_json)
               VALUES (?, ?, ?, ?, ?)""",
            (
                operation_id,
                now,
                snap_dict.get("node_count", 0),
                snap_dict.get("edge_count", 0),
                json.dumps(snap_dict, default=str),
            ),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_latest_snapshot(self) -> dict[str, Any] | None:
        """Return the most recent knowledge snapshot."""
        row = self.conn.execute(
            "SELECT * FROM intel_knowledge_snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row:
            return json.loads(row["snapshot_json"])
        return None

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
