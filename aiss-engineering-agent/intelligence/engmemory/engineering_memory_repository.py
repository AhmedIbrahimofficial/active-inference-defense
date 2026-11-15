"""Engineering Memory Repository — Part 6.

SQLite-backed long-term engineering knowledge store.
Tables use em_ prefix to avoid conflicts with intel_ (Part 1) tables.
All changes are additive migrations — never drops or alters existing columns.
WAL mode for concurrent access.
FTS5 for full-text retrieval when available.
Dedup: exact content_hash match prevents duplicate records.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from intelligence.engmemory.engmemory_models import (
    EngineeringMemoryRecord,
    MemoryCategory,
    MemoryEvaluationReport,
    MemorySearchResult,
    VerificationState,
)

logger = logging.getLogger(__name__)

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS em_records (
    memory_id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    source_file TEXT DEFAULT '',
    source_entity_id TEXT DEFAULT '',
    content_hash TEXT DEFAULT '',
    error_signature TEXT DEFAULT '',
    error_type TEXT DEFAULT '',
    traceback_hash TEXT DEFAULT '',
    root_cause_id TEXT DEFAULT '',
    root_cause_description TEXT DEFAULT '',
    fix_description TEXT DEFAULT '',
    fix_succeeded INTEGER DEFAULT 0,
    evidence_ids TEXT DEFAULT '[]',
    supporting_tests TEXT DEFAULT '[]',
    verification_state TEXT DEFAULT 'unverified',
    verification_evidence TEXT DEFAULT '',
    feedback_source TEXT DEFAULT '',
    verified_at TEXT DEFAULT '',
    source_revision TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    version INTEGER DEFAULT 1,
    superseded_by TEXT DEFAULT '',
    is_synthetic INTEGER DEFAULT 0,
    provenance TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS em_verification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL REFERENCES em_records(memory_id),
    old_state TEXT,
    new_state TEXT,
    feedback TEXT,
    changed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_em_category ON em_records(category);
CREATE INDEX IF NOT EXISTS idx_em_error_sig ON em_records(error_signature);
CREATE INDEX IF NOT EXISTS idx_em_content_hash ON em_records(content_hash);
CREATE INDEX IF NOT EXISTS idx_em_source_file ON em_records(source_file);
CREATE INDEX IF NOT EXISTS idx_em_verification ON em_records(verification_state);
"""


class EngineeringMemoryRepository:
    """SQLite-backed repository for engineering memory records."""

    def __init__(self, db_path: Path | None = None) -> None:
        from intelligence.config.intelligence_config import intelligence_config
        self._db_path = db_path or intelligence_config.db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path))
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        try:
            self.conn.executescript(_SCHEMA)
            self.conn.commit()
            self._ensure_fts()
        except Exception as exc:
            logger.warning("em_records schema init failed: %s", exc)

    def _ensure_fts(self) -> None:
        """Add FTS5 virtual table if supported."""
        try:
            self.conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS em_fts
                USING fts5(memory_id, description, root_cause_description, fix_description,
                           content='em_records', content_rowid='rowid')
            """)
            self.conn.commit()
        except sqlite3.OperationalError:
            pass  # FTS5 not available — fallback to LIKE

    # ── Write ──────────────────────────────────────────────────────────

    def save(self, record: EngineeringMemoryRecord) -> str:
        """Persist a record. Returns memory_id. Prevents exact duplicates."""
        now = datetime.now(UTC).isoformat()
        if not record.created_at:
            record = record.model_copy(update={"created_at": now, "updated_at": now})

        # Compute content hash if not set
        if not record.content_hash:
            raw = json.dumps({
                "category": record.category.value,
                "error_signature": record.error_signature,
                "source_file": record.source_file,
                "description": record.description[:200],
            }, sort_keys=True)
            record = record.model_copy(
                update={"content_hash": hashlib.sha256(raw.encode()).hexdigest()[:16]}
            )

        # Dedup: same content_hash → skip
        existing = self.conn.execute(
            "SELECT memory_id FROM em_records WHERE content_hash = ?",
            (record.content_hash,)
        ).fetchone()
        if existing:
            logger.debug("em_records: duplicate content_hash %s — skipping", record.content_hash)
            return existing["memory_id"]

        self.conn.execute("""
            INSERT OR REPLACE INTO em_records
            (memory_id, category, description, source_file, source_entity_id,
             content_hash, error_signature, error_type, traceback_hash,
             root_cause_id, root_cause_description, fix_description, fix_succeeded,
             evidence_ids, supporting_tests, verification_state, verification_evidence,
             feedback_source, verified_at, source_revision, created_at, updated_at,
             version, superseded_by, is_synthetic, provenance)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            record.memory_id,
            record.category.value,
            record.description,
            record.source_file,
            record.source_entity_id,
            record.content_hash,
            record.error_signature,
            record.error_type,
            record.traceback_hash,
            record.root_cause_id,
            record.root_cause_description,
            record.fix_description,
            int(record.fix_succeeded),
            json.dumps(record.evidence_ids),
            json.dumps(record.supporting_tests),
            record.verification_state.value,
            record.verification_evidence,
            record.feedback_source,
            record.verified_at,
            record.source_revision,
            record.created_at,
            record.updated_at,
            record.version,
            record.superseded_by,
            int(record.is_synthetic),
            record.provenance,
        ))
        self.conn.commit()
        return record.memory_id

    def update_verification(
        self,
        memory_id: str,
        new_state: VerificationState,
        evidence: str = "",
        feedback_source: str = "",
    ) -> bool:
        """Update verification state with history tracking."""
        row = self.conn.execute(
            "SELECT verification_state FROM em_records WHERE memory_id = ?",
            (memory_id,)
        ).fetchone()
        if not row:
            return False

        now = datetime.now(UTC).isoformat()
        self.conn.execute("""
            UPDATE em_records
            SET verification_state=?, verification_evidence=?,
                feedback_source=?, verified_at=?, updated_at=?
            WHERE memory_id=?
        """, (new_state.value, evidence, feedback_source, now, now, memory_id))

        self.conn.execute("""
            INSERT INTO em_verification_history (memory_id, old_state, new_state, feedback, changed_at)
            VALUES (?,?,?,?,?)
        """, (memory_id, row["verification_state"], new_state.value, evidence, now))

        self.conn.commit()
        return True

    # ── Read ───────────────────────────────────────────────────────────

    def get(self, memory_id: str) -> EngineeringMemoryRecord | None:
        row = self.conn.execute(
            "SELECT * FROM em_records WHERE memory_id = ?", (memory_id,)
        ).fetchone()
        return self._row_to_record(row) if row else None

    def search_by_error_signature(
        self, signature: str
    ) -> list[MemorySearchResult]:
        rows = self.conn.execute(
            "SELECT * FROM em_records WHERE error_signature = ? ORDER BY created_at DESC LIMIT 20",
            (signature,)
        ).fetchall()
        return [MemorySearchResult(
            memory_id=r["memory_id"],
            category=r["category"],
            description=r["description"],
            score=1.0,
            match_type="exact_hash",
        ) for r in rows]

    def search_by_text(self, query: str, limit: int = 20) -> list[MemorySearchResult]:
        """Full-text search using FTS5 or LIKE fallback."""
        try:
            rows = self.conn.execute(
                "SELECT memory_id, description, category FROM em_fts WHERE em_fts MATCH ? LIMIT ?",
                (query, limit),
            ).fetchall()
            return [MemorySearchResult(
                memory_id=r["memory_id"],
                category=r["category"],
                description=r["description"],
                score=0.8,
                match_type="fts5",
            ) for r in rows]
        except sqlite3.OperationalError:
            # FTS5 unavailable — LIKE fallback
            like = f"%{query[:50]}%"
            rows = self.conn.execute(
                "SELECT memory_id, description, category FROM em_records "
                "WHERE description LIKE ? OR root_cause_description LIKE ? LIMIT ?",
                (like, like, limit),
            ).fetchall()
            return [MemorySearchResult(
                memory_id=r["memory_id"],
                category=r["category"],
                description=r["description"],
                score=0.5,
                match_type="like_fallback",
            ) for r in rows]

    def get_verified(
        self, category: MemoryCategory | None = None, limit: int = 100
    ) -> list[EngineeringMemoryRecord]:
        """Return verified records, optionally filtered by category."""
        if category:
            rows = self.conn.execute(
                "SELECT * FROM em_records WHERE verification_state = 'verified' "
                "AND category = ? ORDER BY updated_at DESC LIMIT ?",
                (category.value, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM em_records WHERE verification_state = 'verified' "
                "ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_record(r) for r in rows if r]

    def get_recent(self, limit: int = 50) -> list[EngineeringMemoryRecord]:
        rows = self.conn.execute(
            "SELECT * FROM em_records ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_record(r) for r in rows if r]

    def evaluate(self) -> MemoryEvaluationReport:
        """Generate a quality evaluation report."""
        total = self.conn.execute("SELECT COUNT(*) FROM em_records").fetchone()[0]
        verified = self.conn.execute(
            "SELECT COUNT(*) FROM em_records WHERE verification_state='verified'"
        ).fetchone()[0]
        unverified = self.conn.execute(
            "SELECT COUNT(*) FROM em_records WHERE verification_state='unverified'"
        ).fetchone()[0]
        rejected = self.conn.execute(
            "SELECT COUNT(*) FROM em_records WHERE verification_state='rejected'"
        ).fetchone()[0]
        duplicates = total - self.conn.execute(
            "SELECT COUNT(DISTINCT content_hash) FROM em_records"
        ).fetchone()[0]

        notes = []
        if total == 0:
            notes.append("Memory repository is empty")
        if verified == 0 and total > 0:
            notes.append("No verified memories — high-confidence retrieval unavailable")

        quality = 1.0
        if total > 0:
            quality = max(0.0, 1.0 - (rejected / total) * 0.5 - (duplicates / total) * 0.3)

        return MemoryEvaluationReport(
            total_memories=total,
            verified_memories=verified,
            unverified_memories=unverified,
            rejected_memories=rejected,
            duplicate_count=max(0, duplicates),
            quality_score=round(quality, 3),
            notes=notes,
        )

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> EngineeringMemoryRecord:
        d = dict(row)
        d["evidence_ids"] = json.loads(d.get("evidence_ids") or "[]")
        d["supporting_tests"] = json.loads(d.get("supporting_tests") or "[]")
        d["fix_succeeded"] = bool(d.get("fix_succeeded", 0))
        d["is_synthetic"] = bool(d.get("is_synthetic", 0))
        return EngineeringMemoryRecord(**d)
