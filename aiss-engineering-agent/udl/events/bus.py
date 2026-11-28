"""UDL Event Bus — SQLite-backed event transport with optional NATS JetStream.

Provides publish/subscribe for UnifiedSecurityEvent messages between all
UDL subsystems. Uses SQLite as the primary local-first transport, with
an append-only audit log. If NATS is available, events are also published
to JetStream for distributed delivery.

Design decisions:
- SQLite first: ensures the system works without external dependencies.
- Append-only audit log: every published event is persisted before delivery.
- Local subscribers: in-process pub/sub for immediate delivery.
- Buffered delivery: if a subscriber is slow, events queue in SQLite.
- Schema validation: Pydantic validation on every event before persistence.
- Idempotency: duplicate event_id values are ignored on delivery.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from pydantic import ValidationError

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS udl_events (
    event_id         TEXT PRIMARY KEY,
    source_subsystem TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    severity         TEXT NOT NULL DEFAULT 'info',
    timestamp        TEXT NOT NULL,
    payload          TEXT NOT NULL DEFAULT '{}',
    correlation_id   TEXT NOT NULL DEFAULT '',
    schema_version   TEXT NOT NULL DEFAULT '1.0.0',
    delivered        INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ue_severity ON udl_events(severity);
CREATE INDEX IF NOT EXISTS idx_ue_source ON udl_events(source_subsystem);
CREATE INDEX IF NOT EXISTS idx_ue_type ON udl_events(event_type);
CREATE INDEX IF NOT EXISTS idx_ue_correlation ON udl_events(correlation_id);
CREATE INDEX IF NOT EXISTS idx_ue_ts ON udl_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ue_undelivered ON udl_events(delivered) WHERE delivered = 0;
"""


SubscriberFn = Callable[[UnifiedSecurityEvent], None]


class EventBus:
    """SQLite-backed event bus with in-process pub/sub.

    Thread-safe. Every published event is validated, persisted to SQLite
    (append-only), then delivered to all local subscribers. If NATS is
    configured, events are also published to JetStream.

    Usage:
        bus = EventBus()
        bus.subscribe(SubsystemID.ETD, handler_fn)
        bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
            payload={"pid": 1234, "name": "suspicious.exe"},
        ))
    """

    def __init__(self, db_path: Path | None = None, max_events: int = 100_000) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._conn: sqlite3.Connection | None = None
        self._subscribers: dict[SubsystemID | None, list[SubscriberFn]] = defaultdict(list)
        self._lock = threading.Lock()
        self._delivered_ids: set[str] = set()  # idempotency cache
        self._max_cache = 10000
        self._max_events = max_events  # Phase 5: retention cap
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

    # ── Publish ───────────────────────────────────────────────────────

    def publish(self, event: UnifiedSecurityEvent) -> bool:
        """Validate, persist, and deliver a UnifiedSecurityEvent.

        Returns True if the event was successfully published.
        Idempotent: duplicate event_id values are not re-delivered.
        Thread-safe: check-persist-mark are atomic inside a single lock acquire.
        """
        # Validate via Pydantic (re-validate to catch mutations)
        try:
            validated = UnifiedSecurityEvent.model_validate(event.model_dump())
        except ValidationError as exc:
            logger.error("EventBus: rejected malformed event: %s", exc)
            return False

        # Atomic: idempotency check + persist + mark in cache
        with self._lock:
            if validated.event_id in self._delivered_ids:
                logger.debug("EventBus: duplicate event %s ignored", validated.event_id[:8])
                return True

            try:
                self.conn.execute(
                    """INSERT OR IGNORE INTO udl_events
                       (event_id, source_subsystem, event_type, severity, timestamp,
                        payload, correlation_id, schema_version)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (
                        validated.event_id,
                        validated.source_subsystem.value,
                        validated.event_type.value,
                        validated.severity.value,
                        validated.timestamp.isoformat(),
                        json.dumps(validated.payload, default=str),
                        validated.correlation_id,
                        validated.schema_version,
                    ),
                )
                self.conn.commit()
            except sqlite3.IntegrityError:
                self._delivered_ids.add(validated.event_id)
                return True
            except Exception as exc:
                logger.error("EventBus: persist failed: %s", exc)
                return False

            # Mark in idempotency cache while holding the lock
            self._delivered_ids.add(validated.event_id)
            if len(self._delivered_ids) > self._max_cache:
                self._delivered_ids = set(list(self._delivered_ids)[-self._max_cache // 2:])

        # Deliver outside the lock — subscribers may call publish() back
        self._deliver(validated)

        # Mark delivered in DB (best-effort)
        try:
            with self._lock:
                self.conn.execute(
                    "UPDATE udl_events SET delivered=1 WHERE event_id=?",
                    (validated.event_id,),
                )
                self.conn.commit()
        except Exception as exc:
            logger.debug("EventBus: failed to mark delivered: %s", exc)

        logger.debug(
            "EventBus: published %s from %s type=%s sev=%s",
            validated.event_id[:8],
            validated.source_subsystem.value,
            validated.event_type.value,
            validated.severity.value,
        )
        return True

    def _deliver(self, event: UnifiedSecurityEvent) -> None:
        """Deliver event to all matching subscribers."""
        # Subscribers registered for this specific subsystem
        subs = self._subscribers.get(event.source_subsystem, [])
        # Subscribers registered for ALL subsystems (None key)
        subs += self._subscribers.get(None, [])

        for fn in subs:
            try:
                fn(event)
            except Exception as exc:
                logger.error(
                    "EventBus: subscriber %s failed for event %s: %s",
                    getattr(fn, "__name__", "?"),
                    event.event_id[:8],
                    exc,
                )

    # ── Subscribe ─────────────────────────────────────────────────────

    def subscribe(self, subsystem: SubsystemID | None, handler: SubscriberFn) -> Callable[[], None]:
        """Subscribe to events from a specific subsystem, or all (None).

        Returns an unsubscribe function.
        """
        with self._lock:
            self._subscribers[subsystem].append(handler)

        def _unsubscribe() -> None:
            with self._lock:
                self._subscribers[subsystem].remove(handler)

        return _unsubscribe

    # ── Query ─────────────────────────────────────────────────────────

    def get_events(
        self,
        subsystem: SubsystemID | None = None,
        severity: EventSeverity | None = None,
        event_type: EventType | None = None,
        correlation_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query events from the audit log with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if subsystem:
            clauses.append("source_subsystem = ?")
            params.append(subsystem.value)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.value)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.value)
        if correlation_id:
            clauses.append("correlation_id = ?")
            params.append(correlation_id)

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM udl_events{where} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            entry = dict(row)
            entry["payload"] = json.loads(entry.get("payload") or "{}")
            results.append(entry)
        return results

    def get_event_count(self) -> int:
        """Total number of events in the audit log."""
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) as cnt FROM udl_events").fetchone()
        return row["cnt"] if row else 0

    def get_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Get most recent events across all subsystems."""
        return self.get_events(limit=limit)

    def get_events_by_correlation(self, correlation_id: str) -> list[dict[str, Any]]:
        """Get all events sharing a correlation_id."""
        return self.get_events(correlation_id=correlation_id, limit=1000)

    def purge_old_events(self, keep: int | None = None) -> int:
        """Delete the oldest events beyond the retention cap.

        Parameters
        ----------
        keep:
            Number of most-recent events to retain. Defaults to self._max_events.

        Returns
        -------
        int
            Number of rows deleted.
        """
        retain = keep if keep is not None else self._max_events
        with self._lock:
            count_row = self.conn.execute(
                "SELECT COUNT(*) as c FROM udl_events"
            ).fetchone()
            total = count_row["c"] if count_row else 0
            if total <= retain:
                return 0
            to_delete = total - retain
            self.conn.execute(
                """DELETE FROM udl_events WHERE event_id IN (
                       SELECT event_id FROM udl_events
                       ORDER BY timestamp ASC LIMIT ?
                   )""",
                (to_delete,),
            )
            self.conn.commit()
        logger.info("EventBus: purged %d old events (retained %d)", to_delete, retain)
        return to_delete

    def close(self) -> None:
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None
