"""Module 2 — Runtime event persistence layer.

Stores NormalizedEvents and RuntimeSnapshots in SQLite (WAL mode).
Uses bounded retention: events older than ``retention_hours`` are pruned.
Provides efficient queries for the correlation and anomaly detection engines.

Schema:
  runtime_events     — normalized events
  runtime_snapshots  — periodic snapshots for Module 10
  runtime_metrics    — baseline metric state (JSON, keyed by metric_name+component)
  runtime_baselines  — Welford state for anomaly detection
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from intelligence.runtime.runtime_models import (
    AnomalyReport,
    MetricBaseline,
    NormalizedEvent,
    ObservationFreshness,
    RuntimeSnapshot,
)

logger = logging.getLogger(__name__)

# Default retention: keep events for 48 hours, snapshots for 7 days
_DEFAULT_RETENTION_HOURS = 48
_DEFAULT_SNAPSHOT_RETENTION_DAYS = 7
_DEFAULT_MAX_EVENTS = 50_000      # hard cap on stored events


_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_events (
    event_id        TEXT    PRIMARY KEY,
    timestamp       TEXT    NOT NULL,
    received_at     TEXT    NOT NULL,
    category        TEXT    NOT NULL,
    severity        TEXT    NOT NULL,
    freshness       TEXT    NOT NULL DEFAULT 'unknown',
    source          TEXT    NOT NULL DEFAULT '',
    component_id    TEXT    NOT NULL DEFAULT '',
    process_id      INTEGER,
    service_name    TEXT    NOT NULL DEFAULT '',
    message         TEXT    NOT NULL DEFAULT '',
    error_signature TEXT    NOT NULL DEFAULT '',
    traceback       TEXT    NOT NULL DEFAULT '',
    error_type      TEXT    NOT NULL DEFAULT '',
    trace_id        TEXT    NOT NULL DEFAULT '',
    causal_group_id TEXT    NOT NULL DEFAULT '',
    related_file    TEXT    NOT NULL DEFAULT '',
    related_function TEXT   NOT NULL DEFAULT '',
    related_line    INTEGER,
    code_entity_id  TEXT    NOT NULL DEFAULT '',
    code_mapping_confidence REAL NOT NULL DEFAULT 0.0,
    reliability     REAL    NOT NULL DEFAULT 0.5,
    confidence      REAL    NOT NULL DEFAULT 0.5,
    source_ref      TEXT    NOT NULL DEFAULT '',
    raw_text        TEXT    NOT NULL DEFAULT '',
    extra           TEXT    NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_re_timestamp    ON runtime_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_re_category     ON runtime_events(category);
CREATE INDEX IF NOT EXISTS idx_re_severity     ON runtime_events(severity);
CREATE INDEX IF NOT EXISTS idx_re_component    ON runtime_events(component_id);
CREATE INDEX IF NOT EXISTS idx_re_error_sig    ON runtime_events(error_signature);
CREATE INDEX IF NOT EXISTS idx_re_trace        ON runtime_events(trace_id);
CREATE INDEX IF NOT EXISTS idx_re_causal       ON runtime_events(causal_group_id);
CREATE INDEX IF NOT EXISTS idx_re_file         ON runtime_events(related_file);

CREATE TABLE IF NOT EXISTS runtime_snapshots (
    snapshot_id     TEXT PRIMARY KEY,
    taken_at        TEXT NOT NULL,
    freshness       TEXT NOT NULL DEFAULT 'unknown',
    data            TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_rs_taken_at ON runtime_snapshots(taken_at);

CREATE TABLE IF NOT EXISTS runtime_baselines (
    metric_key   TEXT PRIMARY KEY,
    metric_name  TEXT NOT NULL,
    component_id TEXT NOT NULL DEFAULT '',
    n            INTEGER NOT NULL DEFAULT 0,
    mean         REAL    NOT NULL DEFAULT 0.0,
    m2           REAL    NOT NULL DEFAULT 0.0,
    min_value    REAL    NOT NULL DEFAULT 1e308,
    max_value    REAL    NOT NULL DEFAULT -1e308,
    last_updated TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS runtime_anomalies (
    anomaly_id      TEXT PRIMARY KEY,
    anomaly_type    TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    affected_component TEXT NOT NULL DEFAULT '',
    metric_name     TEXT NOT NULL DEFAULT '',
    baseline_value  REAL,
    observed_value  REAL,
    deviation_factor REAL,
    confidence      REAL NOT NULL DEFAULT 0.5,
    detected_at     TEXT NOT NULL,
    is_confirmed    INTEGER NOT NULL DEFAULT 0,
    related_event_ids TEXT NOT NULL DEFAULT '[]',
    notes           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ra_detected_at ON runtime_anomalies(detected_at);
"""


class RuntimeStore:
    """SQLite-backed persistence for Module 2 runtime intelligence.

    Thread-safe via per-call connection acquisition (check_same_thread=False
    plus WAL journal).  Callers should not share connections across threads.
    """

    def __init__(
        self,
        db_path: Path | None = None,
        retention_hours: int = _DEFAULT_RETENTION_HOURS,
        max_events: int = _DEFAULT_MAX_EVENTS,
    ) -> None:
        from config import config as agent_cfg
        self._db_path = db_path or agent_cfg.db_path
        self._retention_hours = retention_hours
        self._max_events = max_events
        self._conn: sqlite3.Connection | None = None
        self._init_schema()

    # ── Connection ────────────────────────────────────────────────────

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(
                str(self._db_path),
                check_same_thread=False,
                timeout=10,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _init_schema(self) -> None:
        try:
            conn = self.conn
            conn.executescript(_SCHEMA)
            conn.commit()
        except Exception as exc:
            logger.error("RuntimeStore schema init failed: %s", exc)

    # ── Event storage ─────────────────────────────────────────────────

    def save_event(self, event: NormalizedEvent) -> bool:
        """Persist a normalized event.  Returns False if already exists (dedup)."""
        try:
            cur = self.conn.execute(
                """INSERT OR IGNORE INTO runtime_events (
                    event_id, timestamp, received_at, category, severity, freshness,
                    source, component_id, process_id, service_name,
                    message, error_signature, traceback, error_type,
                    trace_id, causal_group_id,
                    related_file, related_function, related_line,
                    code_entity_id, code_mapping_confidence,
                    reliability, confidence, source_ref, raw_text, extra
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.received_at.isoformat(),
                    event.category.value,
                    event.severity.value,
                    event.freshness.value,
                    event.source,
                    event.component_id,
                    event.process_id,
                    event.service_name,
                    event.message,
                    event.error_signature,
                    event.traceback,
                    event.error_type,
                    event.trace_id,
                    event.causal_group_id,
                    event.related_file,
                    event.related_function,
                    event.related_line,
                    event.code_entity_id,
                    event.code_mapping_confidence,
                    event.reliability,
                    event.confidence,
                    event.source_ref,
                    event.raw_text[:4096],
                    json.dumps(event.extra),
                ),
            )
            self.conn.commit()
            # rowcount == 0 means INSERT OR IGNORE skipped a duplicate
            return cur.rowcount > 0
        except sqlite3.IntegrityError:
            return False
        except Exception as exc:
            logger.warning("Failed to save runtime event %s: %s", event.event_id, exc)
            return False

    def save_events_batch(self, events: list[NormalizedEvent]) -> int:
        """Persist a batch of events.  Returns count of newly inserted rows."""
        saved = 0
        for ev in events:
            if self.save_event(ev):
                saved += 1
        return saved

    def get_recent_events(
        self,
        limit: int = 100,
        severity: str | None = None,
        category: str | None = None,
        component_id: str | None = None,
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve recent events with optional filters."""
        conditions = []
        params: list[Any] = []

        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if category:
            conditions.append("category = ?")
            params.append(category)
        if component_id:
            conditions.append("component_id = ?")
            params.append(component_id)
        if since:
            conditions.append("timestamp >= ?")
            params.append(since.isoformat())

        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)

        try:
            rows = self.conn.execute(
                f"SELECT * FROM runtime_events {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]
        except Exception as exc:
            logger.warning("get_recent_events failed: %s", exc)
            return []

    def get_events_for_correlation(
        self,
        window_seconds: int = 30,
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve events within a time window suitable for correlation."""
        if since is None:
            since = datetime.now(UTC) - timedelta(seconds=window_seconds)
        try:
            rows = self.conn.execute(
                "SELECT * FROM runtime_events WHERE timestamp >= ? ORDER BY timestamp ASC",
                (since.isoformat(),),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]
        except Exception as exc:
            logger.warning("get_events_for_correlation failed: %s", exc)
            return []

    def get_events_by_error_signature(self, signature: str, limit: int = 20) -> list[dict[str, Any]]:
        """Find events with the same normalised error signature."""
        try:
            rows = self.conn.execute(
                "SELECT * FROM runtime_events WHERE error_signature = ? ORDER BY timestamp DESC LIMIT ?",
                (signature, limit),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]
        except Exception as exc:
            logger.warning("get_events_by_error_signature failed: %s", exc)
            return []

    def count_events_since(self, since: datetime, severity: str | None = None) -> int:
        """Count events since a given time, optionally filtered by severity."""
        try:
            if severity:
                row = self.conn.execute(
                    "SELECT COUNT(*) FROM runtime_events WHERE timestamp >= ? AND severity = ?",
                    (since.isoformat(), severity),
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT COUNT(*) FROM runtime_events WHERE timestamp >= ?",
                    (since.isoformat(),),
                ).fetchone()
            return row[0] if row else 0
        except Exception as exc:
            logger.warning("count_events_since failed: %s", exc)
            return 0

    # ── Snapshots ─────────────────────────────────────────────────────

    def save_snapshot(self, snapshot: RuntimeSnapshot) -> None:
        try:
            self.conn.execute(
                "INSERT OR REPLACE INTO runtime_snapshots (snapshot_id, taken_at, freshness, data) VALUES (?,?,?,?)",
                (
                    snapshot.snapshot_id,
                    snapshot.taken_at.isoformat(),
                    snapshot.freshness.value,
                    snapshot.model_dump_json(),
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.warning("save_snapshot failed: %s", exc)

    def get_latest_snapshot(self) -> dict[str, Any] | None:
        try:
            row = self.conn.execute(
                "SELECT * FROM runtime_snapshots ORDER BY taken_at DESC LIMIT 1"
            ).fetchone()
            if row:
                data = json.loads(row["data"])
                data["freshness"] = row["freshness"]
                return data
            return None
        except Exception as exc:
            logger.warning("get_latest_snapshot failed: %s", exc)
            return None

    # ── Baselines ─────────────────────────────────────────────────────

    def load_baseline(self, metric_name: str, component_id: str = "") -> MetricBaseline:
        """Load a Welford baseline from SQLite, or return a fresh one."""
        key = f"{component_id}:{metric_name}"
        try:
            row = self.conn.execute(
                "SELECT * FROM runtime_baselines WHERE metric_key = ?", (key,)
            ).fetchone()
            if row:
                b = MetricBaseline(
                    metric_name=metric_name,
                    component_id=component_id,
                    n=row["n"],
                    mean=row["mean"],
                    m2=row["m2"],
                    min_value=row["min_value"],
                    max_value=row["max_value"],
                    last_updated=datetime.fromisoformat(row["last_updated"]),
                )
                return b
        except Exception as exc:
            logger.debug("load_baseline(%s) failed: %s", key, exc)
        return MetricBaseline(metric_name=metric_name, component_id=component_id)

    def save_baseline(self, baseline: MetricBaseline) -> None:
        key = f"{baseline.component_id}:{baseline.metric_name}"
        try:
            self.conn.execute(
                """INSERT OR REPLACE INTO runtime_baselines
                   (metric_key, metric_name, component_id, n, mean, m2, min_value, max_value, last_updated)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    key,
                    baseline.metric_name,
                    baseline.component_id,
                    baseline.n,
                    baseline.mean,
                    baseline.m2,
                    baseline.min_value,
                    baseline.max_value,
                    baseline.last_updated.isoformat(),
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.warning("save_baseline(%s) failed: %s", key, exc)

    # ── Anomalies ─────────────────────────────────────────────────────

    def save_anomaly(self, anomaly: AnomalyReport) -> None:
        try:
            self.conn.execute(
                """INSERT OR REPLACE INTO runtime_anomalies
                   (anomaly_id, anomaly_type, description, affected_component,
                    metric_name, baseline_value, observed_value, deviation_factor,
                    confidence, detected_at, is_confirmed, related_event_ids, notes)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    anomaly.anomaly_id,
                    anomaly.anomaly_type.value,
                    anomaly.description,
                    anomaly.affected_component,
                    anomaly.metric_name,
                    anomaly.baseline_value,
                    anomaly.observed_value,
                    anomaly.deviation_factor,
                    anomaly.confidence,
                    anomaly.detected_at.isoformat(),
                    int(anomaly.is_confirmed),
                    json.dumps(anomaly.related_event_ids),
                    anomaly.notes,
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.warning("save_anomaly failed: %s", exc)

    def get_active_anomalies(self, limit: int = 20) -> list[dict[str, Any]]:
        try:
            rows = self.conn.execute(
                "SELECT * FROM runtime_anomalies ORDER BY detected_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        except Exception as exc:
            logger.warning("get_active_anomalies failed: %s", exc)
            return []

    # ── Retention ─────────────────────────────────────────────────────

    def prune_old_events(self) -> int:
        """Delete events older than retention_hours.  Returns rows deleted."""
        cutoff = (datetime.now(UTC) - timedelta(hours=self._retention_hours)).isoformat()
        try:
            cur = self.conn.execute(
                "DELETE FROM runtime_events WHERE timestamp < ?", (cutoff,)
            )
            self.conn.commit()
            deleted = cur.rowcount

            # Also enforce hard cap
            count_row = self.conn.execute("SELECT COUNT(*) FROM runtime_events").fetchone()
            count = count_row[0] if count_row else 0
            if count > self._max_events:
                excess = count - self._max_events
                self.conn.execute(
                    """DELETE FROM runtime_events WHERE event_id IN (
                        SELECT event_id FROM runtime_events ORDER BY timestamp ASC LIMIT ?
                    )""",
                    (excess,),
                )
                self.conn.commit()
                deleted += excess
            return deleted
        except Exception as exc:
            logger.warning("prune_old_events failed: %s", exc)
            return 0

    def prune_old_snapshots(self) -> int:
        cutoff = (
            datetime.now(UTC) - timedelta(days=_DEFAULT_SNAPSHOT_RETENTION_DAYS)
        ).isoformat()
        try:
            cur = self.conn.execute(
                "DELETE FROM runtime_snapshots WHERE taken_at < ?", (cutoff,)
            )
            self.conn.commit()
            return cur.rowcount
        except Exception as exc:
            logger.warning("prune_old_snapshots failed: %s", exc)
            return 0

    # ── Utilities ─────────────────────────────────────────────────────

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for field in ("extra",):
            if isinstance(d.get(field), str):
                try:
                    d[field] = json.loads(d[field])
                except Exception:
                    d[field] = {}
        return d
