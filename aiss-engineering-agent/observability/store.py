"""SQLite persistence, retention, archival, and queries for observability."""

from __future__ import annotations

import gzip
import json
import logging
import sqlite3
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from observability.models import EventRecord, HealthRecord, LogRecord, MetricSample, SpanRecord
from observability.redaction import redact

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS obs_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    component_id TEXT NOT NULL DEFAULT '',
    component_name TEXT NOT NULL DEFAULT '',
    event_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',
    operation_id TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    span_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL DEFAULT 'log',
    message TEXT NOT NULL DEFAULT '',
    error_details TEXT NOT NULL DEFAULT '',
    context_json TEXT NOT NULL DEFAULT '{}',
    source_ref TEXT NOT NULL DEFAULT '',
    subsystem_refs_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_obs_logs_ts ON obs_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_obs_logs_severity ON obs_logs(severity);
CREATE INDEX IF NOT EXISTS idx_obs_logs_component ON obs_logs(component_id, component_name);
CREATE INDEX IF NOT EXISTS idx_obs_logs_trace ON obs_logs(trace_id);
CREATE INDEX IF NOT EXISTS idx_obs_logs_operation ON obs_logs(operation_id);

CREATE TABLE IF NOT EXISTS obs_metrics (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    name TEXT NOT NULL,
    value REAL NOT NULL,
    unit TEXT NOT NULL DEFAULT '',
    component_id TEXT NOT NULL DEFAULT '',
    metric_type TEXT NOT NULL DEFAULT 'gauge',
    labels_json TEXT NOT NULL DEFAULT '{}',
    source_ref TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_obs_metrics_ts ON obs_metrics(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_obs_metrics_name ON obs_metrics(name, component_id);

CREATE TABLE IF NOT EXISTS obs_spans (
    span_id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    parent_span_id TEXT NOT NULL DEFAULT '',
    operation_id TEXT NOT NULL DEFAULT '',
    component_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'internal',
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'unset',
    error TEXT NOT NULL DEFAULT '',
    attributes_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_obs_spans_trace ON obs_spans(trace_id, start_time);
CREATE INDEX IF NOT EXISTS idx_obs_spans_start ON obs_spans(start_time DESC);
CREATE INDEX IF NOT EXISTS idx_obs_spans_operation ON obs_spans(operation_id);

CREATE TABLE IF NOT EXISTS obs_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    received_at TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    correlation_id TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    operation_id TEXT NOT NULL DEFAULT '',
    component_id TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    source_ref TEXT NOT NULL DEFAULT '',
    schema_version TEXT NOT NULL DEFAULT '1.0.0'
);
CREATE INDEX IF NOT EXISTS idx_obs_events_ts ON obs_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_obs_events_type ON obs_events(event_type);
CREATE INDEX IF NOT EXISTS idx_obs_events_source ON obs_events(source);
CREATE INDEX IF NOT EXISTS idx_obs_events_trace ON obs_events(trace_id);
CREATE INDEX IF NOT EXISTS idx_obs_events_correlation ON obs_events(correlation_id);

CREATE TABLE IF NOT EXISTS obs_subscribers (
    name TEXT PRIMARY KEY,
    event_types_json TEXT NOT NULL DEFAULT '[]',
    durable INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS obs_deliveries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    subscriber_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TEXT NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    UNIQUE(event_id, subscriber_name)
);
CREATE INDEX IF NOT EXISTS idx_obs_delivery_pending ON obs_deliveries(status, available_at, seq);
CREATE INDEX IF NOT EXISTS idx_obs_delivery_subscriber ON obs_deliveries(subscriber_name, status);

CREATE TABLE IF NOT EXISTS obs_health (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    component TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'healthy',
    checked_at TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS obs_archives (
    archive_id TEXT PRIMARY KEY,
    file_path TEXT NOT NULL UNIQUE,
    source_start_seq INTEGER NOT NULL,
    source_end_seq INTEGER NOT NULL,
    record_count INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


class ObservabilityStore:
    def __init__(
        self,
        db_path: Path,
        *,
        archive_dir: Path | None = None,
        retention_days: int = 14,
        metric_retention_hours: int = 72,
        max_log_rows: int = 50_000,
    ) -> None:
        self.db_path = Path(db_path)
        self.archive_dir = Path(archive_dir or (Path.home() / ".aiss" / "observability" / "archives"))
        self.retention_days = max(1, retention_days)
        self.metric_retention_hours = max(1, metric_retention_hours)
        self.max_log_rows = max(100, max_log_rows)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._failures: dict[str, int] = {}
        self._open()

    def _open(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._open()
        assert self._conn is not None
        return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def record_failure(self, component: str) -> None:
        with self._lock:
            self._failures[component] = self._failures.get(component, 0) + 1

    @property
    def failures(self) -> dict[str, int]:
        with self._lock:
            return dict(self._failures)

    def _write(self, sql: str, params: tuple[Any, ...]) -> sqlite3.Cursor:
        with self._lock:
            try:
                cursor = self.conn.execute(sql, params)
                self.conn.commit()
                return cursor
            except Exception:
                self.conn.rollback()
                raise

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(redact(value), default=str, separators=(",", ":"))

    @staticmethod
    def _decode(row: sqlite3.Row, fields: tuple[str, ...]) -> dict[str, Any]:
        result = dict(row)
        for field in fields:
            try:
                result[field.removesuffix("_json")] = json.loads(result.get(field) or "{}")
            except (TypeError, ValueError):
                result[field.removesuffix("_json")] = {}
            result.pop(field, None)
        return result

    def save_log(self, record: LogRecord) -> bool:
        safe = record.model_copy(deep=True)
        safe.message = redact(safe.message)
        safe.error_details = redact(safe.error_details)
        safe.context = redact(safe.context)
        safe.metadata = redact(safe.metadata)
        try:
            self._write(
                """INSERT OR IGNORE INTO obs_logs (
                    log_id, timestamp, component_id, component_name, event_id, severity,
                    operation_id, trace_id, span_id, event_type, message, error_details,
                    context_json, source_ref, subsystem_refs_json, metadata_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    safe.log_id, safe.timestamp.isoformat(), safe.component_id, safe.component_name,
                    safe.event_id, safe.severity, safe.operation_id, safe.trace_id, safe.span_id,
                    safe.event_type, safe.message, safe.error_details, self._json(safe.context),
                    safe.source_ref, self._json(safe.subsystem_refs), self._json(safe.metadata),
                ),
            )
            return True
        except Exception as exc:
            self.record_failure("logging")
            logger.debug("Observability log persistence failed: %s", exc)
            return False

    def query_logs(
        self,
        *,
        limit: int = 100,
        severity: str = "",
        component: str = "",
        trace_id: str = "",
        operation_id: str = "",
        event_type: str = "",
        search: str = "",
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (
            ("severity", severity), ("component_id", component), ("trace_id", trace_id),
            ("operation_id", operation_id), ("event_type", event_type),
        ):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if search:
            clauses.append("(message LIKE ? OR component_name LIKE ? OR source_ref LIKE ?)")
            params.extend([f"%{search}%"] * 3)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since.astimezone(UTC).isoformat())
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.append(max(1, min(limit, 500)))
        try:
            rows = self._rows(f"SELECT * FROM obs_logs{where} ORDER BY seq DESC LIMIT ?", tuple(params))
            return [self._decode(row, ("context_json", "subsystem_refs_json", "metadata_json")) for row in rows]
        except Exception as exc:
            self.record_failure("logging")
            logger.debug("Observability log query failed: %s", exc)
            return []

    def save_metric(self, sample: MetricSample) -> bool:
        safe = sample.model_copy(deep=True)
        safe.labels = redact(safe.labels)
        try:
            self._write(
                """INSERT OR IGNORE INTO obs_metrics (
                    metric_id, timestamp, name, value, unit, component_id, metric_type, labels_json, source_ref
                ) VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    safe.metric_id, safe.timestamp.isoformat(), safe.name, safe.value, safe.unit,
                    safe.component_id, safe.metric_type, self._json(safe.labels), safe.source_ref,
                ),
            )
            return True
        except Exception as exc:
            self.record_failure("metrics")
            logger.debug("Observability metric persistence failed: %s", exc)
            return False

    def save_metrics(self, samples: list[MetricSample]) -> int:
        return sum(1 for sample in samples if self.save_metric(sample))

    def query_metrics(
        self,
        *, names: list[str] | None = None, component: str = "", since: datetime | None = None, limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if names:
            clauses.append(f"name IN ({','.join('?' for _ in names)})")
            params.extend(names)
        if component:
            clauses.append("component_id = ?")
            params.append(component)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since.astimezone(UTC).isoformat())
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.append(max(1, min(limit, 2000)))
        try:
            rows = self._rows(f"SELECT * FROM obs_metrics{where} ORDER BY seq DESC LIMIT ?", tuple(params))
            return [self._decode(row, ("labels_json",)) for row in rows]
        except Exception as exc:
            self.record_failure("metrics")
            return []

    def latest_metrics(self) -> list[dict[str, Any]]:
        try:
            rows = self._rows(
                """SELECT m.* FROM obs_metrics m JOIN (
                    SELECT name, component_id, MAX(seq) AS max_seq FROM obs_metrics GROUP BY name, component_id
                ) latest ON m.seq = latest.max_seq ORDER BY m.name, m.component_id"""
            )
            return [self._decode(row, ("labels_json",)) for row in rows]
        except Exception:
            self.record_failure("metrics")
            return []

    def save_span(self, span: SpanRecord) -> bool:
        safe = span.model_copy(deep=True)
        safe.error = redact(safe.error)
        safe.attributes = redact(safe.attributes)
        try:
            self._write(
                """INSERT OR REPLACE INTO obs_spans (
                    span_id, trace_id, parent_span_id, operation_id, component_id, name, kind,
                    start_time, end_time, duration_ms, status, error, attributes_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    safe.span_id, safe.trace_id, safe.parent_span_id, safe.operation_id,
                    safe.component_id, safe.name, safe.kind, safe.start_time.isoformat(),
                    safe.end_time.isoformat(), safe.duration_ms, safe.status, safe.error,
                    self._json(safe.attributes),
                ),
            )
            return True
        except Exception as exc:
            self.record_failure("tracing")
            logger.debug("Observability span persistence failed: %s", exc)
            return False

    def list_traces(self, limit: int = 50) -> list[dict[str, Any]]:
        try:
            rows = self._rows(
                """SELECT trace_id, MIN(start_time) AS started_at, MAX(end_time) AS ended_at,
                    COUNT(*) AS span_count, SUM(CASE WHEN status='error' THEN 1 ELSE 0 END) AS error_count,
                    MAX(operation_id) AS operation_id, MAX(component_id) AS component_id
                    FROM obs_spans GROUP BY trace_id ORDER BY MIN(start_time) DESC LIMIT ?""",
                (max(1, min(limit, 200)),),
            )
            return [dict(row) for row in rows]
        except Exception:
            self.record_failure("tracing")
            return []

    def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        try:
            rows = self._rows("SELECT * FROM obs_spans WHERE trace_id=? ORDER BY start_time, span_id", (trace_id,))
            return [self._decode(row, ("attributes_json",)) for row in rows]
        except Exception:
            self.record_failure("tracing")
            return []

    def get_operation(self, operation_id: str) -> dict[str, Any]:
        spans = self._rows("SELECT * FROM obs_spans WHERE operation_id=? ORDER BY start_time", (operation_id,))
        return {
            "logs": self.query_logs(operation_id=operation_id, limit=200),
            "events": self.query_events(operation_id=operation_id, limit=200),
            "spans": [self._decode(row, ("attributes_json",)) for row in spans],
        }

    def save_event(self, event: EventRecord) -> bool:
        safe = event.model_copy(deep=True)
        safe.payload = redact(safe.payload)
        try:
            cursor = self._write(
                """INSERT OR IGNORE INTO obs_events (
                    event_id, timestamp, received_at, source, event_type, severity, correlation_id,
                    trace_id, operation_id, component_id, payload_json, source_ref, schema_version
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    safe.event_id, safe.timestamp.isoformat(), safe.received_at.isoformat(), safe.source,
                    safe.event_type, safe.severity, safe.correlation_id, safe.trace_id, safe.operation_id,
                    safe.component_id, self._json(safe.payload), safe.source_ref, safe.schema_version,
                ),
            )
            return cursor.rowcount > 0
        except Exception as exc:
            self.record_failure("events")
            logger.debug("Observability event persistence failed: %s", exc)
            return False

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        try:
            rows = self._rows("SELECT * FROM obs_events WHERE event_id=?", (event_id,))
            return self._decode(rows[0], ("payload_json",)) if rows else None
        except Exception:
            self.record_failure("events")
            return None

    def query_events(
        self,
        *, after_seq: int = 0, limit: int = 100, severity: str = "", source: str = "",
        event_type: str = "", correlation_id: str = "", trace_id: str = "", operation_id: str = "",
    ) -> list[dict[str, Any]]:
        clauses = ["seq > ?"]
        params: list[Any] = [after_seq]
        for column, value in (
            ("severity", severity), ("source", source), ("event_type", event_type),
            ("correlation_id", correlation_id), ("trace_id", trace_id), ("operation_id", operation_id),
        ):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        params.append(max(1, min(limit, 500)))
        try:
            rows = self._rows(
                f"SELECT * FROM obs_events WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ?", tuple(params)
            )
            return [self._decode(row, ("payload_json",)) for row in rows]
        except Exception:
            self.record_failure("events")
            return []

    def upsert_health(self, record: HealthRecord) -> bool:
        safe = record.model_copy(deep=True)
        safe.details = redact(safe.details)
        try:
            self._write(
                """INSERT OR REPLACE INTO obs_health (component, status, checked_at, details_json) VALUES (?,?,?,?)""",
                (safe.component, safe.status, safe.checked_at.isoformat(), self._json(safe.details)),
            )
            return True
        except Exception:
            self.record_failure("health")
            return False

    def get_health(self) -> list[dict[str, Any]]:
        try:
            rows = self._rows("SELECT * FROM obs_health ORDER BY component")
            return [self._decode(row, ("details_json",)) for row in rows]
        except Exception:
            self.record_failure("health")
            return []

    def stream_since(
        self, *, log_seq: int = 0, metric_seq: int = 0, event_seq: int = 0, health_seq: int = 0, limit: int = 200,
    ) -> dict[str, Any]:
        cap = max(1, min(limit, 500))
        logs = self._rows("SELECT * FROM obs_logs WHERE seq>? ORDER BY seq LIMIT ?", (log_seq, cap))
        metrics = self._rows("SELECT * FROM obs_metrics WHERE seq>? ORDER BY seq LIMIT ?", (metric_seq, cap))
        events = self._rows("SELECT * FROM obs_events WHERE seq>? ORDER BY seq LIMIT ?", (event_seq, cap))
        health = self._rows("SELECT * FROM obs_health WHERE seq>? ORDER BY seq LIMIT ?", (health_seq, cap))
        return {
            "logs": [self._decode(row, ("context_json", "subsystem_refs_json", "metadata_json")) for row in logs],
            "metrics": [self._decode(row, ("labels_json",)) for row in metrics],
            "events": [self._decode(row, ("payload_json",)) for row in events],
            "health": [self._decode(row, ("details_json",)) for row in health],
            "cursors": {
                "log_seq": logs[-1]["seq"] if logs else log_seq,
                "metric_seq": metrics[-1]["seq"] if metrics else metric_seq,
                "event_seq": events[-1]["seq"] if events else event_seq,
                "health_seq": health[-1]["seq"] if health else health_seq,
            },
        }

    def latest_cursors(self) -> dict[str, int]:
        def maximum(table: str) -> int:
            row = self._rows(f"SELECT COALESCE(MAX(seq),0) AS value FROM {table}")
            return int(row[0]["value"]) if row else 0
        return {
            "log_seq": maximum("obs_logs"), "metric_seq": maximum("obs_metrics"),
            "event_seq": maximum("obs_events"), "health_seq": maximum("obs_health"),
        }

    def counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for table in ("obs_logs", "obs_metrics", "obs_spans", "obs_events"):
            row = self._rows(f"SELECT COUNT(*) AS value FROM {table}")
            result[table] = int(row[0]["value"]) if row else 0
        return result

    def storage_stats(self) -> dict[str, Any]:
        try:
            row = self._rows("PRAGMA page_count")[0]
            pages = int(row[0])
            row = self._rows("PRAGMA page_size")[0]
            page_size = int(row[0])
            archive_bytes = sum(path.stat().st_size for path in self.archive_dir.glob("*.jsonl.gz") if path.is_file())
            return {
                "database_bytes": self.db_path.stat().st_size if self.db_path.exists() else 0,
                "page_bytes": pages * page_size,
                "archive_bytes": archive_bytes,
                **self.counts(),
            }
        except Exception:
            self.record_failure("storage")
            return {}

    def quick_check(self) -> tuple[bool, str]:
        try:
            rows = self._rows("PRAGMA quick_check")
            messages = [str(row[0]) for row in rows]
            return (len(messages) == 1 and messages[0] == "ok"), "; ".join(messages)
        except Exception as exc:
            self.record_failure("storage")
            return False, str(exc)

    def archive_and_prune(self) -> dict[str, int]:
        cutoff = (datetime.now(UTC) - timedelta(days=self.retention_days)).isoformat()
        metric_cutoff = (datetime.now(UTC) - timedelta(hours=self.metric_retention_hours)).isoformat()
        span_cutoff = (datetime.now(UTC) - timedelta(days=self.retention_days)).isoformat()
        delivery_cutoff = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        archived = 0
        try:
            with self._lock:
                rows = self.conn.execute(
                    """SELECT * FROM obs_logs WHERE timestamp < ? OR seq <= (
                        SELECT COALESCE(MAX(seq),0) - ? FROM obs_logs
                    ) ORDER BY seq LIMIT 5000""",
                    (cutoff, self.max_log_rows),
                ).fetchall()
                if rows:
                    archive_id = str(uuid.uuid4())
                    path = self.archive_dir / f"logs-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{archive_id[:8]}.jsonl.gz"
                    payload = "\n".join(
                        json.dumps(self._decode(row, ("context_json", "subsystem_refs_json", "metadata_json")), default=str)
                        for row in rows
                    ).encode("utf-8")
                    with gzip.open(path, "wb", compresslevel=6) as handle:
                        handle.write(payload)
                    self.conn.execute(
                        """INSERT INTO obs_archives (
                            archive_id, file_path, source_start_seq, source_end_seq, record_count, size_bytes, created_at
                        ) VALUES (?,?,?,?,?,?,?)""",
                        (archive_id, str(path), rows[0]["seq"], rows[-1]["seq"], len(rows), path.stat().st_size, datetime.now(UTC).isoformat()),
                    )
                    self.conn.executemany("DELETE FROM obs_logs WHERE seq=?", [(row["seq"],) for row in rows])
                    self.conn.execute("DELETE FROM obs_metrics WHERE timestamp<?", (metric_cutoff,))
                    self.conn.execute("DELETE FROM obs_spans WHERE end_time<?", (span_cutoff,))
                    self.conn.execute("DELETE FROM obs_events WHERE timestamp<? AND event_id NOT IN (SELECT event_id FROM obs_deliveries WHERE status IN ('pending','dead'))", (cutoff,))
                    self.conn.execute("DELETE FROM obs_deliveries WHERE status='delivered' AND delivered_at<? AND event_id NOT IN (SELECT event_id FROM obs_events)", (delivery_cutoff,))
                    self.conn.commit()
                    archived = len(rows)
                else:
                    self.conn.execute("DELETE FROM obs_metrics WHERE timestamp<?", (metric_cutoff,))
                    self.conn.execute("DELETE FROM obs_spans WHERE end_time<?", (span_cutoff,))
                    self.conn.execute("DELETE FROM obs_events WHERE timestamp<? AND event_id NOT IN (SELECT event_id FROM obs_deliveries WHERE status IN ('pending','dead'))", (cutoff,))
                    self.conn.execute("DELETE FROM obs_deliveries WHERE status='delivered' AND delivered_at<? AND event_id NOT IN (SELECT event_id FROM obs_events)", (delivery_cutoff,))
                    self.conn.commit()
            archives = sorted(self.archive_dir.glob("*.jsonl.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
            for old in archives[30:]:
                old.unlink(missing_ok=True)
                self._write("DELETE FROM obs_archives WHERE file_path=?", (str(old),))
        except Exception as exc:
            self.record_failure("retention")
            logger.debug("Observability retention failed: %s", exc)
        return {"logs_archived": archived}
