"""Feedback processor — ingests feedback and historical results into SQLite.

P1.0 scope: Data collection only.
- Store feedback records.
- Store historical results.
- Store evaluation samples.
- Store model version metadata.
- Store learning events.

No training or self-modification occurs here.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from intelligence.learning.learning_models import (
    EvaluationSample,
    FeedbackPolarity,
    FeedbackRecord,
    HistoricalResult,
    LearningEvent,
    LearningEventType,
    ModelVersionMetadata,
)


class FeedbackProcessor:
    """Stores and retrieves feedback and learning data."""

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
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS intel_feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feedback_id TEXT UNIQUE NOT NULL,
                operation_id TEXT NOT NULL,
                polarity TEXT NOT NULL,
                correct_hypothesis_id TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                feedback_source TEXT DEFAULT 'human',
                timestamp TEXT NOT NULL,
                metadata TEXT DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS intel_historical_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                result_id TEXT UNIQUE NOT NULL,
                operation_id TEXT NOT NULL,
                operation_type TEXT NOT NULL,
                context_summary TEXT DEFAULT '{}',
                top_hypothesis_id TEXT DEFAULT '',
                top_hypothesis_claim TEXT DEFAULT '',
                confidence REAL DEFAULT 0.0,
                confidence_band TEXT DEFAULT '',
                evidence_count INTEGER DEFAULT 0,
                has_contradictions INTEGER DEFAULT 0,
                recorded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intel_evaluation_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sample_id TEXT UNIQUE NOT NULL,
                context_input TEXT DEFAULT '{}',
                expected_hypothesis_id TEXT DEFAULT '',
                expected_confidence_band TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intel_model_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version_id TEXT UNIQUE NOT NULL,
                description TEXT DEFAULT '',
                config_json TEXT DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS intel_learning_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                event_type TEXT NOT NULL,
                related_id TEXT DEFAULT '',
                summary TEXT DEFAULT '',
                timestamp TEXT NOT NULL,
                data TEXT DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_intel_fb_op
                ON intel_feedback(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_hr_op
                ON intel_historical_results(operation_id);
            CREATE INDEX IF NOT EXISTS idx_intel_le_ts
                ON intel_learning_events(timestamp);
            """
        )
        conn.commit()
        conn.close()

    # ── Feedback ───────────────────────────────────────────────────────

    def record_feedback(
        self,
        operation_id: str,
        polarity: FeedbackPolarity,
        correct_hypothesis_id: str = "",
        notes: str = "",
        feedback_source: str = "human",
        metadata: dict[str, Any] | None = None,
    ) -> FeedbackRecord:
        """Record feedback for a previous intelligence operation."""
        fb = FeedbackRecord(
            feedback_id=str(uuid.uuid4()),
            operation_id=operation_id,
            polarity=polarity,
            correct_hypothesis_id=correct_hypothesis_id,
            notes=notes,
            feedback_source=feedback_source,
            metadata=metadata or {},
        )
        self.conn.execute(
            """INSERT OR IGNORE INTO intel_feedback
               (feedback_id, operation_id, polarity, correct_hypothesis_id,
                notes, feedback_source, timestamp, metadata)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                fb.feedback_id, fb.operation_id, fb.polarity.value,
                fb.correct_hypothesis_id, fb.notes, fb.feedback_source,
                fb.timestamp, json.dumps(fb.metadata),
            ),
        )
        self.conn.commit()
        self._log_event(
            LearningEventType.FEEDBACK_RECEIVED,
            fb.feedback_id,
            f"Feedback '{polarity.value}' for operation {operation_id}",
        )
        return fb

    def get_feedback(self, operation_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_feedback WHERE operation_id = ?",
            (operation_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Historical results ─────────────────────────────────────────────

    def ingest_result(self, result: HistoricalResult) -> None:
        """Store a historical intelligence result."""
        self.conn.execute(
            """INSERT OR IGNORE INTO intel_historical_results
               (result_id, operation_id, operation_type, context_summary,
                top_hypothesis_id, top_hypothesis_claim, confidence,
                confidence_band, evidence_count, has_contradictions, recorded_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result.result_id, result.operation_id, result.operation_type,
                json.dumps(result.context_summary, default=str),
                result.top_hypothesis_id, result.top_hypothesis_claim,
                result.confidence, result.confidence_band,
                result.evidence_count, int(result.has_contradictions),
                result.recorded_at,
            ),
        )
        self.conn.commit()
        self._log_event(
            LearningEventType.RESULT_INGESTED,
            result.result_id,
            f"Result ingested for operation {result.operation_id}",
        )

    def get_historical_results(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_historical_results ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Evaluation samples ─────────────────────────────────────────────

    def add_evaluation_sample(self, sample: EvaluationSample) -> None:
        self.conn.execute(
            """INSERT OR IGNORE INTO intel_evaluation_samples
               (sample_id, context_input, expected_hypothesis_id,
                expected_confidence_band, notes, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                sample.sample_id,
                json.dumps(sample.context_input, default=str),
                sample.expected_hypothesis_id,
                sample.expected_confidence_band,
                sample.notes,
                sample.created_at,
            ),
        )
        self.conn.commit()
        self._log_event(
            LearningEventType.DATASET_UPDATED,
            sample.sample_id,
            f"Evaluation sample added: {sample.sample_id}",
        )

    def get_evaluation_samples(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_evaluation_samples ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Model versions ─────────────────────────────────────────────────

    def record_model_version(self, version: ModelVersionMetadata) -> None:
        self.conn.execute(
            """INSERT OR IGNORE INTO intel_model_versions
               (version_id, description, config_json, created_at)
               VALUES (?, ?, ?, ?)""",
            (
                version.version_id,
                version.description,
                json.dumps(version.model_dump(), default=str),
                version.created_at,
            ),
        )
        self.conn.commit()
        self._log_event(
            LearningEventType.MODEL_VERSION_RECORDED,
            version.version_id,
            f"Model version recorded: {version.version_id}",
        )

    # ── Learning events ────────────────────────────────────────────────

    def _log_event(
        self,
        event_type: LearningEventType,
        related_id: str,
        summary: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        ev = LearningEvent(
            event_id=str(uuid.uuid4()),
            event_type=event_type,
            related_id=related_id,
            summary=summary,
            data=data or {},
        )
        self.conn.execute(
            """INSERT INTO intel_learning_events
               (event_id, event_type, related_id, summary, timestamp, data)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                ev.event_id, ev.event_type.value, ev.related_id,
                ev.summary, ev.timestamp, json.dumps(ev.data, default=str),
            ),
        )
        self.conn.commit()

    def get_learning_events(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM intel_learning_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
