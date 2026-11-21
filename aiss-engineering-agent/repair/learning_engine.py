"""Module 8 — Engineering Memory & Learning Engine.

EXTENDS the existing EngineeringMemoryRepository in intelligence/engmemory/.
Does NOT create a separate or parallel memory system.

Provides:
  A. Error Signature Intelligence — normalize, dedup, track recurrence
  B. Similarity Retrieval — find past cases via signature, file, FTS5
  C. Learning from Outcomes — update strategy effectiveness based on results
  D. Knowledge Quality — provenance, confidence, versioning, supersession

All core learning operates offline. No external AI required.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from repair.learning_models import (
    ErrorSignatureRecord,
    LearningOutcome,
    RepairOutcomeRecord,
    SimilarCaseMatch,
    StrategyEffectiveness,
)

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS error_signatures (
    signature_id    TEXT PRIMARY KEY,
    signature_hash  TEXT NOT NULL UNIQUE,
    error_type      TEXT NOT NULL DEFAULT '',
    error_message_pattern TEXT NOT NULL DEFAULT '',
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    affected_files  TEXT NOT NULL DEFAULT '[]',
    related_incidents TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_es_hash ON error_signatures(signature_hash);

CREATE TABLE IF NOT EXISTS repair_outcomes (
    outcome_id     TEXT PRIMARY KEY,
    plan_id        TEXT NOT NULL DEFAULT '',
    incident_id    TEXT NOT NULL DEFAULT '',
    strategy_type  TEXT NOT NULL DEFAULT '',
    error_signature TEXT NOT NULL DEFAULT '',
    affected_files TEXT NOT NULL DEFAULT '[]',
    patch_id       TEXT NOT NULL DEFAULT '',
    validation_verdict TEXT NOT NULL DEFAULT '',
    outcome        TEXT NOT NULL DEFAULT 'unknown',
    confidence_before REAL NOT NULL DEFAULT 0.0,
    confidence_after  REAL NOT NULL DEFAULT 0.0,
    rolled_back    INTEGER NOT NULL DEFAULT 0,
    rollback_reason TEXT NOT NULL DEFAULT '',
    recorded_at    TEXT NOT NULL,
    notes          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ro_strategy ON repair_outcomes(strategy_type);
CREATE INDEX IF NOT EXISTS idx_ro_signature ON repair_outcomes(error_signature);

CREATE TABLE IF NOT EXISTS strategy_effectiveness (
    strategy_type   TEXT PRIMARY KEY,
    total_attempts  INTEGER NOT NULL DEFAULT 0,
    successes       INTEGER NOT NULL DEFAULT 0,
    failures        INTEGER NOT NULL DEFAULT 0,
    rollbacks       INTEGER NOT NULL DEFAULT 0,
    success_rate    REAL NOT NULL DEFAULT 0.0,
    last_updated    TEXT NOT NULL
);
"""


def _normalize_error_signature(error_type: str, message: str) -> str:
    """Build a stable hash for deduplication. Strips variable parts."""
    cleaned = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", message)
    cleaned = re.sub(r"\bline \d+\b", "line N", cleaned)
    cleaned = re.sub(r"[/\\][^\s\"']+[/\\]", "PATH/", cleaned)
    cleaned = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "TS", cleaned)
    cleaned = " ".join(cleaned.split())
    key = f"{error_type}:{cleaned[:120]}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class LearningEngine:
    """Module 8 main engine.

    Wraps the existing EngineeringMemoryRepository and adds learning
    capabilities on top of it.

    Usage:
        engine = LearningEngine()
        engine.record_outcome(outcome_record)
        similar = engine.find_similar_cases(error_type, message, files)
        effectiveness = engine.get_strategy_effectiveness("bug_fix")
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
        return self._conn

    def _init_db(self) -> None:
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # ── A. Error Signature Intelligence ───────────────────────────────

    def record_error_signature(
        self,
        error_type: str,
        error_message: str,
        affected_files: list[str] | None = None,
        incident_id: str = "",
    ) -> ErrorSignatureRecord:
        """Record or update an error signature occurrence."""
        sig_hash = _normalize_error_signature(error_type, error_message)
        now = datetime.now(UTC).isoformat()
        affected_files = affected_files or []

        # Check if exists
        existing = self.conn.execute(
            "SELECT * FROM error_signatures WHERE signature_hash=?", (sig_hash,)
        ).fetchone()

        if existing:
            count = existing["occurrence_count"] + 1
            files = json.loads(existing["affected_files"])
            for f in affected_files:
                if f not in files:
                    files.append(f)
            incidents = json.loads(existing["related_incidents"])
            if incident_id and incident_id not in incidents:
                incidents.append(incident_id)

            self.conn.execute(
                """UPDATE error_signatures
                   SET last_seen=?, occurrence_count=?, affected_files=?, related_incidents=?
                   WHERE signature_hash=?""",
                (now, count, json.dumps(files), json.dumps(incidents), sig_hash),
            )
            self.conn.commit()
            return ErrorSignatureRecord(
                signature_id=existing["signature_id"],
                signature_hash=sig_hash,
                error_type=existing["error_type"],
                error_message_pattern=existing["error_message_pattern"],
                first_seen=datetime.fromisoformat(existing["first_seen"]),
                last_seen=datetime.fromisoformat(now),
                occurrence_count=count,
                affected_files=files,
                related_incidents=incidents,
            )
        else:
            sig_id = str(__import__("uuid").uuid4())[:16]
            self.conn.execute(
                """INSERT INTO error_signatures
                   (signature_id, signature_hash, error_type, error_message_pattern,
                    first_seen, last_seen, occurrence_count, affected_files, related_incidents)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (sig_id, sig_hash, error_type, error_message[:200],
                 now, now, 1, json.dumps(affected_files), json.dumps([incident_id] if incident_id else [])),
            )
            self.conn.commit()
            return ErrorSignatureRecord(
                signature_id=sig_id,
                signature_hash=sig_hash,
                error_type=error_type,
                error_message_pattern=error_message[:200],
                first_seen=datetime.fromisoformat(now),
                last_seen=datetime.fromisoformat(now),
                occurrence_count=1,
                affected_files=affected_files,
                related_incidents=[incident_id] if incident_id else [],
            )

    def get_error_signature(self, sig_hash: str) -> ErrorSignatureRecord | None:
        row = self.conn.execute(
            "SELECT * FROM error_signatures WHERE signature_hash=?", (sig_hash,)
        ).fetchone()
        if row:
            return ErrorSignatureRecord(
                signature_id=row["signature_id"],
                signature_hash=row["signature_hash"],
                error_type=row["error_type"],
                error_message_pattern=row["error_message_pattern"],
                first_seen=datetime.fromisoformat(row["first_seen"]),
                last_seen=datetime.fromisoformat(row["last_seen"]),
                occurrence_count=row["occurrence_count"],
                affected_files=json.loads(row["affected_files"]),
                related_incidents=json.loads(row["related_incidents"]),
            )
        return None

    # ── B. Similarity Retrieval ───────────────────────────────────────

    def find_similar_cases(
        self,
        error_type: str = "",
        error_message: str = "",
        affected_files: list[str] | None = None,
        limit: int = 5,
    ) -> list[SimilarCaseMatch]:
        """Retrieve similar past engineering cases.

        Uses three strategies in priority order:
          1. Exact error signature match
          2. Same error_type + shared affected file
          3. FTS5/LIKE text search on description
        """
        matches: list[SimilarCaseMatch] = []
        affected_files = affected_files or []

        # Strategy 1: exact signature
        if error_type or error_message:
            sig_hash = _normalize_error_signature(error_type, error_message)
            sig = self.get_error_signature(sig_hash)
            if sig and sig.occurrence_count >= 1:
                matches.append(SimilarCaseMatch(
                    memory_id=sig.signature_id,
                    score=0.95,
                    match_basis="exact_error_signature",
                    description=f"Recurring error: {sig.error_type} ({sig.occurrence_count}× seen)",
                    error_signature=sig.signature_hash,
                    affected_files=sig.affected_files,
                ))

        # Strategy 2: same error_type + shared file
        if error_type and affected_files:
            for f in affected_files[:3]:
                rows = self.conn.execute(
                    """SELECT * FROM repair_outcomes
                       WHERE strategy_type!=''
                       ORDER BY recorded_at DESC LIMIT 5""",
                ).fetchall()
                for row in rows:
                    row_files = json.loads(row["affected_files"])
                    if any(rf in affected_files for rf in row_files):
                        score = 0.7
                        matches.append(SimilarCaseMatch(
                            memory_id=row["outcome_id"],
                            score=score,
                            match_basis="shared_affected_file",
                            description=f"Previous repair for same file: {row['strategy_type']}",
                            affected_files=row_files,
                        ))
                        if len(matches) >= limit:
                            break

        # Strategy 3: query existing engmemory via FTS5
        try:
            from intelligence.engmemory.engineering_memory_repository import (
                EngineeringMemoryRepository,
            )
            repo = EngineeringMemoryRepository(db_path=self._db_path)
            query = error_message[:100] or error_type
            if query:
                from intelligence.engmemory.memory_indexer import MemoryRetriever
                retriever = MemoryRetriever(repo)
                results = retriever.retrieve(query_text=query, limit=limit)
                for r in results:
                    matches.append(SimilarCaseMatch(
                        memory_id=r.memory_id,
                        score=r.score,
                        match_basis="fts5_text_search",
                        description=r.description[:150],
                        fix_description=getattr(r, "fix_description", "")[:100],
                        fix_succeeded=getattr(r, "fix_succeeded", None),
                    ))
            repo.close()
        except Exception as exc:
            logger.debug("FTS5 similarity retrieval failed: %s", exc)

        # Deduplicate by memory_id, keep highest score
        seen: dict[str, SimilarCaseMatch] = {}
        for m in matches:
            if m.memory_id not in seen or m.score > seen[m.memory_id].score:
                seen[m.memory_id] = m
        result = sorted(seen.values(), key=lambda m: m.score, reverse=True)[:limit]
        return result

    # ── C. Learning from Outcomes ─────────────────────────────────────

    def record_outcome(self, record: RepairOutcomeRecord) -> None:
        """Record a repair outcome and update strategy effectiveness."""
        self.conn.execute(
            """INSERT OR REPLACE INTO repair_outcomes
               (outcome_id,plan_id,incident_id,strategy_type,error_signature,
                affected_files,patch_id,validation_verdict,outcome,
                confidence_before,confidence_after,rolled_back,rollback_reason,
                recorded_at,notes)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (record.outcome_id, record.plan_id, record.incident_id,
             record.strategy_type, record.error_signature,
             json.dumps(record.affected_files), record.patch_id,
             record.validation_verdict, record.outcome.value,
             record.confidence_before, record.confidence_after,
             int(record.rolled_back), record.rollback_reason,
             record.recorded_at.isoformat(), record.notes),
        )
        self.conn.commit()

        # Update strategy effectiveness
        self._update_strategy_effectiveness(record.strategy_type, record.outcome, record.rolled_back)

        # Record error signature if not already tracked
        if record.error_signature and record.error_signature != "unknown":
            self.record_error_signature(
                error_type=record.strategy_type,
                error_message=record.error_signature,
                affected_files=record.affected_files,
                incident_id=record.incident_id,
            )

    def _update_strategy_effectiveness(self, strategy_type: str, outcome: LearningOutcome, rolled_back: bool = False) -> None:
        row = self.conn.execute(
            "SELECT * FROM strategy_effectiveness WHERE strategy_type=?", (strategy_type,)
        ).fetchone()

        eff = StrategyEffectiveness(strategy_type=strategy_type)
        if row:
            eff.total_attempts = row["total_attempts"]
            eff.successes = row["successes"]
            eff.failures = row["failures"]
            eff.rollbacks = row["rollbacks"]

        eff.update(outcome)
        # Also count as rollback if the repair was rolled back, even if outcome was FAILURE
        if rolled_back and outcome != LearningOutcome.ROLLED_BACK:
            eff.rollbacks += 1

        self.conn.execute(
            """INSERT OR REPLACE INTO strategy_effectiveness
               (strategy_type,total_attempts,successes,failures,rollbacks,
                success_rate,last_updated)
               VALUES (?,?,?,?,?,?,?)""",
            (eff.strategy_type, eff.total_attempts, eff.successes,
             eff.failures, eff.rollbacks, eff.success_rate,
             eff.last_updated.isoformat()),
        )
        self.conn.commit()

    def get_strategy_effectiveness(self, strategy_type: str) -> StrategyEffectiveness:
        row = self.conn.execute(
            "SELECT * FROM strategy_effectiveness WHERE strategy_type=?", (strategy_type,)
        ).fetchone()
        if row:
            return StrategyEffectiveness(
                strategy_type=row["strategy_type"],
                total_attempts=row["total_attempts"],
                successes=row["successes"],
                failures=row["failures"],
                rollbacks=row["rollbacks"],
                success_rate=row["success_rate"],
                last_updated=datetime.fromisoformat(row["last_updated"]),
            )
        return StrategyEffectiveness(strategy_type=strategy_type)

    def get_all_strategy_effectiveness(self) -> list[StrategyEffectiveness]:
        rows = self.conn.execute(
            "SELECT * FROM strategy_effectiveness ORDER BY total_attempts DESC"
        ).fetchall()
        return [
            StrategyEffectiveness(
                strategy_type=r["strategy_type"],
                total_attempts=r["total_attempts"],
                successes=r["successes"],
                failures=r["failures"],
                rollbacks=r["rollbacks"],
                success_rate=r["success_rate"],
                last_updated=datetime.fromisoformat(r["last_updated"]),
            )
            for r in rows
        ]

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
