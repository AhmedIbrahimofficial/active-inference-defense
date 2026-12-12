"""Central event publication with durable, retrying, ordered delivery."""

from __future__ import annotations

import json
import logging
import queue
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from observability.context import current_context
from observability.models import EventRecord
from observability.store import ObservabilityStore

logger = logging.getLogger(__name__)
Handler = Callable[[EventRecord], None]


class EventHub:
    def __init__(
        self,
        store: ObservabilityStore,
        *,
        queue_size: int = 1024,
        max_attempts: int = 5,
        retry_base_seconds: float = 1.0,
    ) -> None:
        self.store = store
        self.max_attempts = max(1, max_attempts)
        self.retry_base_seconds = max(0.1, retry_base_seconds)
        self._handlers: dict[str, Handler] = {}
        self._live_handlers: dict[str, Handler] = {}
        self._queue: queue.Queue[int] = queue.Queue(maxsize=max(1, queue_size))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._counters = {"published": 0, "delivered": 0, "failed": 0, "retried": 0, "dead": 0, "backpressure": 0}

    def subscribe(
        self,
        name: str,
        handler: Handler,
        *,
        event_types: list[str] | None = None,
        durable: bool = True,
    ) -> None:
        if not name or not callable(handler):
            raise ValueError("A subscriber name and callable handler are required")
        with self._lock:
            if durable:
                self._handlers[name] = handler
            else:
                self._live_handlers[name] = handler
        if durable:
            self.store._write(
                """INSERT INTO obs_subscribers (name, event_types_json, durable, active, created_at)
                VALUES (?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET event_types_json=excluded.event_types_json,
                    durable=excluded.durable, active=1""",
                (name, json.dumps(event_types or []), 1, 1, datetime.now(UTC).isoformat()),
            )

    def unsubscribe(self, name: str) -> None:
        with self._lock:
            self._handlers.pop(name, None)
            self._live_handlers.pop(name, None)
        self.store._write("UPDATE obs_subscribers SET active=0 WHERE name=?", (name,))

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._recover_deliveries()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aiss-observability-events", daemon=True)
        self._thread.start()

    def _recover_deliveries(self) -> None:
        subscribers = self.store._rows("SELECT * FROM obs_subscribers WHERE durable=1 AND active=1")
        for subscriber in subscribers:
            name = subscriber["name"]
            if name not in self._handlers:
                continue
            try:
                allowed = json.loads(subscriber["event_types_json"] or "[]")
            except (TypeError, ValueError):
                allowed = []
            after_seq = 0
            while True:
                rows = self.store._rows(
                    """SELECT e.seq, e.event_id, e.event_type FROM obs_events e
                    LEFT JOIN obs_deliveries d ON d.event_id=e.event_id AND d.subscriber_name=?
                    WHERE d.seq IS NULL AND e.seq>? ORDER BY e.seq LIMIT 1000""",
                    (name, after_seq),
                )
                if not rows:
                    break
                for row in rows:
                    if allowed and row["event_type"] not in allowed and not any(
                        row["event_type"].startswith(prefix.rstrip("*")) for prefix in allowed if prefix.endswith("*")
                    ):
                        continue
                    try:
                        cursor = self.store._write(
                            """INSERT OR IGNORE INTO obs_deliveries
                            (event_id, subscriber_name, status, attempts, available_at, last_error, created_at)
                            VALUES (?,?,'pending',0,?,'',?)""",
                            (row["event_id"], name, datetime.now(UTC).isoformat(), datetime.now(UTC).isoformat()),
                        )
                        if cursor.rowcount > 0:
                            self._enqueue(cursor.lastrowid)
                    except Exception as exc:
                        self._failure("delivery_recovery", exc)
                after_seq = int(rows[-1]["seq"])

    def close(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def publish(self, event: EventRecord) -> bool:
        context = current_context()
        if not event.trace_id:
            event.trace_id = context.trace_id
        if not event.operation_id:
            event.operation_id = context.operation_id
        if not event.correlation_id:
            event.correlation_id = context.correlation_id or context.trace_id
        if not event.component_id:
            event.component_id = context.component_id
        if not self.store.save_event(event):
            return False
        with self._lock:
            self._counters["published"] += 1
        self._create_deliveries(event)
        for handler in list(self._live_handlers.values()):
            try:
                handler(event)
            except Exception as exc:
                self._failure("live_subscriber", exc)
        return True

    def _create_deliveries(self, event: EventRecord) -> None:
        subscribers = self.store._rows("SELECT * FROM obs_subscribers WHERE durable=1 AND active=1")
        for subscriber in subscribers:
            try:
                allowed = json.loads(subscriber["event_types_json"] or "[]")
            except (TypeError, ValueError):
                allowed = []
            if allowed and event.event_type not in allowed and not any(
                event.event_type.startswith(prefix.rstrip("*")) for prefix in allowed if prefix.endswith("*")
            ):
                continue
            name = subscriber["name"]
            if name not in self._handlers:
                continue
            try:
                cursor = self.store._write(
                    """INSERT OR IGNORE INTO obs_deliveries (
                        event_id, subscriber_name, status, attempts, available_at, last_error, created_at
                    ) VALUES (?,?,'pending',0,?,'',?)""",
                    (event.event_id, name, datetime.now(UTC).isoformat(), datetime.now(UTC).isoformat()),
                )
                if cursor.rowcount > 0:
                    self._enqueue(cursor.lastrowid)
            except Exception as exc:
                self._failure("delivery_enqueue", exc)

    def _enqueue(self, delivery_seq: int) -> None:
        try:
            self._queue.put_nowait(int(delivery_seq))
        except queue.Full:
            with self._lock:
                self._counters["backpressure"] += 1

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                delivery_seq = self._queue.get(timeout=0.5)
            except queue.Empty:
                delivery_seq = self._next_pending_seq()
                if delivery_seq is None:
                    continue
            try:
                self._process(delivery_seq)
            except Exception as exc:
                self._failure("delivery_worker", exc)
                self._stop.wait(0.25)
            if self._queue.empty():
                pending = self._next_pending_seq()
                if pending is not None:
                    self._enqueue(pending)

    def _next_pending_seq(self) -> int | None:
        rows = self.store._rows(
            "SELECT seq FROM obs_deliveries WHERE status='pending' AND available_at<=? ORDER BY seq LIMIT 1",
            (datetime.now(UTC).isoformat(),),
        )
        return int(rows[0]["seq"]) if rows else None

    def _process(self, delivery_seq: int) -> None:
        rows = self.store._rows("SELECT * FROM obs_deliveries WHERE seq=?", (delivery_seq,))
        if not rows:
            return
        delivery = rows[0]
        if delivery["status"] != "pending":
            return
        if delivery["available_at"] > datetime.now(UTC).isoformat():
            return
        handler = self._handlers.get(delivery["subscriber_name"])
        if handler is None:
            return
        earlier = self.store._rows(
            """SELECT seq FROM obs_deliveries WHERE subscriber_name=? AND status='pending' AND seq<?
            ORDER BY seq LIMIT 1""",
            (delivery["subscriber_name"], delivery_seq),
        )
        if earlier:
            return
        try:
            event_data = self.store.get_event(delivery["event_id"])
            if event_data is None:
                raise ValueError("Event data is missing")
            event = EventRecord.model_validate(event_data)
        except Exception as exc:
            self._fail_delivery(delivery, delivery_seq, exc)
            return
        try:
            handler(event)
        except Exception as exc:
            self._fail_delivery(delivery, delivery_seq, exc)
        else:
            self.store._write(
                "UPDATE obs_deliveries SET status='delivered', delivered_at=?, last_error='' WHERE seq=?",
                (datetime.now(UTC).isoformat(), delivery_seq),
            )
            with self._lock:
                self._counters["delivered"] += 1

    def _fail_delivery(self, delivery: Any, delivery_seq: int, exc: Exception) -> None:
        attempts = int(delivery["attempts"]) + 1
        with self._lock:
            self._counters["failed"] += 1
        if attempts >= self.max_attempts:
            self.store._write(
                "UPDATE obs_deliveries SET status='dead', attempts=?, last_error=? WHERE seq=?",
                (attempts, str(exc)[:2000], delivery_seq),
            )
            with self._lock:
                self._counters["dead"] += 1
        else:
            delay = self.retry_base_seconds * (2 ** (attempts - 1))
            self.store._write(
                "UPDATE obs_deliveries SET status='pending', attempts=?, available_at=?, last_error=? WHERE seq=?",
                (attempts, (datetime.now(UTC) + timedelta(seconds=delay)).isoformat(), str(exc)[:2000], delivery_seq),
            )
            with self._lock:
                self._counters["retried"] += 1

    def _failure(self, component: str, exc: Exception) -> None:
        self.store.record_failure(component)
        logger.warning("EventHub %s failed: %s", component, exc)

    def retry_dead(self, limit: int = 100) -> int:
        rows = self.store._rows("SELECT seq FROM obs_deliveries WHERE status='dead' ORDER BY seq LIMIT ?", (limit,))
        for row in rows:
            self.store._write(
                "UPDATE obs_deliveries SET status='pending', attempts=0, available_at=?, last_error='' WHERE seq=?",
                (datetime.now(UTC).isoformat(), row["seq"]),
            )
            self._enqueue(int(row["seq"]))
        return len(rows)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
        rows = self.store._rows("SELECT status, COUNT(*) AS count FROM obs_deliveries GROUP BY status")
        by_status = {row["status"]: int(row["count"]) for row in rows}
        return {
            **counters,
            "queue_depth": self._queue.qsize(),
            "pending": by_status.get("pending", 0),
            "delivered": by_status.get("delivered", 0),
            "dead": by_status.get("dead", 0),
        }
