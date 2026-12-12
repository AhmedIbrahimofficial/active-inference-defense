"""Unified observability runtime service."""

from __future__ import annotations

import hashlib
import json
import math
import socket
import sqlite3
import sys
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

from observability.context import current_context, span_context
from observability.hub import EventHub
from observability.logging_handler import attach_logging, detach_logging
from observability.models import EventRecord, HealthRecord, LogRecord, MetricSample, SpanRecord
from observability.store import ObservabilityStore


class ObservabilityService:
    def __init__(
        self,
        db_path: Path | None = None,
        *,
        interval_seconds: float | None = None,
        archive_dir: Path | None = None,
    ) -> None:
        from config import config

        self.db_path = Path(db_path or config.db_path)
        self.interval_seconds = max(1.0, float(interval_seconds or config.observability_interval_seconds))
        self.store = ObservabilityStore(
            self.db_path,
            archive_dir=archive_dir or config.observability_archive_dir / "archives",
            retention_days=config.observability_retention_days,
            metric_retention_hours=config.observability_metric_retention_hours,
            max_log_rows=config.observability_max_log_rows,
        )
        self.hub = EventHub(
            self.store,
            queue_size=config.observability_queue_size,
            max_attempts=config.observability_delivery_max_attempts,
        )
        self._event_bus: Any = None
        self._udl_core: Any = None
        self._udl_store: Any = None
        self._unsubscribe_udl: Any = None
        self._log_handler: Any = None
        self._incident_bridge: Any = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._collect_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._started = False
        self._last_collection: datetime | None = None
        self._last_maintenance: datetime | None = None
        self._last_request_metrics = datetime.now(UTC)
        self._last_udl_sync = datetime.min.replace(tzinfo=UTC)
        self._cycles = 0
        self._requests: deque[tuple[datetime, float, int]] = deque(maxlen=2000)
        self._node_counts: Counter[tuple[str, str]] = Counter()
        self._last_node_ingest: datetime | None = None
        self._pipeline_failures: Counter[str] = Counter()
        self._last_fallback = 0.0
        try:
            import psutil
            self._psutil = psutil
            psutil.cpu_percent(interval=None)
            psutil.Process().cpu_percent(interval=None)
        except ImportError:
            self._psutil = None

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._log_handler = attach_logging(self.store, self.record_failure)
        try:
            from observability.incident_bridge import ObservabilityIncidentBridge

            self._incident_bridge = ObservabilityIncidentBridge(self.db_path)
            self._incident_bridge.attach(self.hub)
        except Exception as exc:
            self._incident_bridge = None
            self.record_failure("incident_bridge", exc)
        self.hub.start()
        self._thread = threading.Thread(target=self._run, name="aiss-observability-collector", daemon=True)
        self._thread.start()
        self.collect_once()
        self.publish_event("observability.started", source="observability", severity="info")

    def close(self) -> None:
        if not self._started and self._thread is None:
            self.hub.close()
            self.store.close()
            return
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._unsubscribe_udl:
            self._unsubscribe_udl()
        if self._log_handler:
            detach_logging(self._log_handler)
        self.publish_event("observability.stopped", source="observability", severity="info")
        self.hub.close()
        if self._incident_bridge:
            self._incident_bridge.close()
            self._incident_bridge = None
        self.store.close()
        self._started = False

    def attach_udl(self, core: Any) -> None:
        self._udl_core = core
        self._udl_store = getattr(core, "udl_store", None)
        self._event_bus = getattr(core, "event_bus", None)
        if self._event_bus:
            self._unsubscribe_udl = self._event_bus.subscribe(None, self._on_udl_event)
            self._sync_udl_events()

    def _on_udl_event(self, event: Any) -> None:
        self.publish_event(
            f"udl.{getattr(event.event_type, 'value', event.event_type)}",
            source=f"udl.{getattr(event.source_subsystem, 'value', event.source_subsystem)}",
            severity=getattr(event.severity, "value", event.severity),
            correlation_id=event.correlation_id,
            component_id=getattr(event.source_subsystem, "value", event.source_subsystem),
            event_id=f"udl:{event.event_id}",
            payload=event.payload,
            source_ref=f"udl_events:{event.event_id}",
        )

    def _sync_udl_events(self) -> None:
        if not self._event_bus:
            return
        try:
            for event in self._event_bus.get_recent_events(limit=200):
                self.publish_event(
                    f"udl.{event['event_type']}",
                    source=f"udl.{event['source_subsystem']}",
                    severity=event.get("severity", "info"),
                    correlation_id=event.get("correlation_id", ""),
                    component_id=event.get("source_subsystem", ""),
                    event_id=f"udl:{event['event_id']}",
                    payload=event.get("payload", {}),
                    source_ref=f"udl_events:{event['event_id']}",
                )
            self._last_udl_sync = datetime.now(UTC)
        except Exception as exc:
            self.record_failure("events")

    def _run(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            try:
                self.collect_once()
            except Exception as exc:
                self.record_failure("collector", exc)

    def collect_once(self) -> None:
        if not self._collect_lock.acquire(blocking=False):
            return
        try:
            self._cycles += 1
            samples: list[MetricSample] = []
            samples.extend(self._system_metrics())
            samples.extend(self._database_metrics())
            samples.extend(self._request_metrics())
            samples.extend(self._hub_metrics())
            samples.extend(self._udl_metrics())
            samples.extend(self._heartbeat_metrics())
            samples.extend(self._runtime_metrics())
            samples.extend(self._node_metrics())
            samples.extend(self._worker_metrics())
            self.store.save_metrics(samples)
            self._last_collection = datetime.now(UTC)
            if self._cycles % 30 == 0 and datetime.now(UTC) - self._last_udl_sync > timedelta(seconds=30):
                self._sync_udl_events()
            if self._cycles % 60 == 0:
                self.store.archive_and_prune()
                self._last_maintenance = datetime.now(UTC)
            if self._cycles % 6 == 0:
                self.store.quick_check()
            self._update_health()
        except Exception as exc:
            self.record_failure("collector", exc)
        finally:
            self._collect_lock.release()

    def _system_metrics(self) -> list[MetricSample]:
        now = datetime.now(UTC)
        source = "psutil" if self._psutil else "unavailable"
        if not self._psutil:
            return [MetricSample(name="system.collector.available", value=0, component_id="system", source_ref=source, timestamp=now)]
        psutil = self._psutil
        memory = psutil.virtual_memory()
        process = psutil.Process()
        disk = psutil.disk_usage(str(self.db_path.parent))
        try:
            open_files = len(process.open_files())
        except (OSError, psutil.Error):
            open_files = 0
        return [
            MetricSample(name="system.cpu.percent", value=psutil.cpu_percent(interval=None), unit="percent", component_id="system", source_ref=source, timestamp=now),
            MetricSample(name="system.memory.percent", value=memory.percent, unit="percent", component_id="system", source_ref=source, timestamp=now),
            MetricSample(name="system.memory.available_bytes", value=float(memory.available), unit="bytes", component_id="system", source_ref=source, timestamp=now),
            MetricSample(name="system.process.count", value=float(len(psutil.pids())), unit="count", component_id="system", source_ref=source, timestamp=now),
            MetricSample(name="system.disk.free_bytes", value=float(disk.free), unit="bytes", component_id="system", source_ref=source, timestamp=now),
            MetricSample(name="process.cpu.percent", value=process.cpu_percent(interval=None), unit="percent", component_id="engineering-api", source_ref=f"pid:{process.pid}", timestamp=now),
            MetricSample(name="process.memory.rss_bytes", value=float(process.memory_info().rss), unit="bytes", component_id="engineering-api", source_ref=f"pid:{process.pid}", timestamp=now),
            MetricSample(name="process.threads", value=float(process.num_threads()), unit="count", component_id="engineering-api", source_ref=f"pid:{process.pid}", timestamp=now),
            MetricSample(name="process.open_files", value=float(open_files), unit="count", component_id="engineering-api", source_ref=f"pid:{process.pid}", timestamp=now),
            MetricSample(name="dashboard.available", value=self._port_available(), unit="boolean", component_id="dashboard", source_ref=f"127.0.0.1:{self._dashboard_port()}", timestamp=now),
        ]

    def _database_metrics(self) -> list[MetricSample]:
        start = time.perf_counter()
        available = 0.0
        error = ""
        try:
            self.store._rows("SELECT 1")
            available = 1.0
        except Exception as exc:
            error = str(exc)
            self.record_failure("database")
        latency = (time.perf_counter() - start) * 1000
        stats = self.store.storage_stats()
        failures = self.store.failures.get("database", 0)
        return [
            MetricSample(name="database.available", value=available, unit="boolean", component_id="database", source_ref=str(self.db_path)),
            MetricSample(name="database.latency.ms", value=latency, unit="milliseconds", component_id="database", source_ref="SELECT 1"),
            MetricSample(name="database.connection_failures", value=float(failures), unit="count", metric_type="counter", component_id="database", source_ref="observability-store"),
            MetricSample(name="database.size_bytes", value=float(stats.get("database_bytes", 0)), unit="bytes", component_id="database", source_ref=str(self.db_path)),
        ]

    def _request_metrics(self) -> list[MetricSample]:
        now = datetime.now(UTC)
        with self._metrics_lock:
            recent = [item for item in self._requests if item[0] >= self._last_request_metrics]
            self._last_request_metrics = now
        if not recent:
            return []
        durations = sorted(item[1] for item in recent)
        errors = sum(1 for _, _, status in recent if status >= 500)
        p95 = durations[min(len(durations) - 1, math.ceil(len(durations) * 0.95) - 1)]
        window = max(1.0, self.interval_seconds)
        return [
            MetricSample(name="http.requests", value=float(len(recent)), unit="count", metric_type="counter", component_id="api", labels={"window_seconds": window}),
            MetricSample(name="http.errors", value=float(errors), unit="count", metric_type="counter", component_id="api", labels={"window_seconds": window}),
            MetricSample(name="http.request_rate", value=len(recent) / window, unit="per_second", component_id="api", labels={"window_seconds": window}),
            MetricSample(name="http.latency.avg_ms", value=sum(durations) / len(durations), unit="milliseconds", component_id="api"),
            MetricSample(name="http.latency.p95_ms", value=p95, unit="milliseconds", component_id="api"),
            MetricSample(name="http.error_rate", value=errors / len(recent), unit="ratio", component_id="api"),
        ]

    def _hub_metrics(self) -> list[MetricSample]:
        stats = self.hub.stats()
        return [
            MetricSample(name="events.queue_depth", value=float(stats["pending"] + stats["queue_depth"]), unit="count", component_id="events"),
            MetricSample(name="events.pending", value=float(stats["pending"]), unit="count", component_id="events"),
            MetricSample(name="events.dead", value=float(stats["dead"]), unit="count", metric_type="counter", component_id="events"),
            MetricSample(name="events.delivered", value=float(stats["delivered"]), unit="count", metric_type="counter", component_id="events"),
            MetricSample(name="events.backpressure", value=float(stats["backpressure"]), unit="count", metric_type="counter", component_id="events"),
        ]

    def _udl_metrics(self) -> list[MetricSample]:
        if not self._udl_store:
            return []
        try:
            records = self._udl_store.get_module_health()
            healthy = sum(1 for record in records if record.get("status") == "healthy")
            return [
                MetricSample(name="udl.subsystems.total", value=float(len(records)), unit="count", component_id="udl"),
                MetricSample(name="udl.subsystems.healthy", value=float(healthy), unit="count", component_id="udl"),
            ]
        except Exception:
            self.record_failure("udl")
            return []

    def _heartbeat_metrics(self) -> list[MetricSample]:
        try:
            rows = self.store._rows("SELECT * FROM heartbeat_log ORDER BY id DESC LIMIT 1")
            if not rows:
                return []
            row = rows[0]
            components = json.loads(row["components_json"] or "{}")
            healthy = sum(1 for value in components.values() if str(value.get("status", "")).lower() in ("ok", "healthy"))
            return [
                MetricSample(name="heartbeat.components.healthy", value=float(healthy), unit="count", component_id="heartbeat"),
                MetricSample(name="heartbeat.duration.ms", value=float(row["duration_ms"] or 0), unit="milliseconds", component_id="heartbeat", source_ref=f"heartbeat_log:{row['id']}"),
            ]
        except Exception:
            return []

    def _runtime_metrics(self) -> list[MetricSample]:
        since = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        try:
            rows = self.store._rows("SELECT category, severity FROM runtime_events WHERE timestamp>=?", (since,))
        except Exception:
            return []
        if not rows:
            return []
        passes = sum(1 for row in rows if row["category"] == "test_pass")
        failures = sum(1 for row in rows if row["category"] == "test_failure")
        errors = sum(1 for row in rows if row["severity"] in ("error", "critical"))
        samples = [
            MetricSample(name="runtime.events", value=float(len(rows)), unit="count", metric_type="counter", component_id="runtime"),
            MetricSample(name="runtime.errors", value=float(errors), unit="count", metric_type="counter", component_id="runtime"),
        ]
        if passes + failures:
            samples.append(MetricSample(name="verification.success_rate", value=passes / (passes + failures), unit="ratio", component_id="verification"))
        return samples

    def _node_metrics(self) -> list[MetricSample]:
        with self._metrics_lock:
            counts = list(self._node_counts.items())
            self._node_counts.clear()
        return [
            MetricSample(
                name="agent.events", value=float(count), unit="count", metric_type="counter",
                component_id="node-agent", labels={"agent": agent, "action": action},
            )
            for (agent, action), count in counts
        ]

    def _worker_metrics(self) -> list[MetricSample]:
        return [
            MetricSample(name="worker.observability_collector.alive", value=float(bool(self._thread and self._thread.is_alive())), unit="boolean", component_id="observability"),
            MetricSample(name="worker.observability_events.alive", value=float(bool(self.hub._thread and self.hub._thread.is_alive())), unit="boolean", component_id="events"),
        ]

    def _update_health(self) -> None:
        now = datetime.now(UTC)
        failures = self.store.failures
        age = (now - self._last_collection).total_seconds() if self._last_collection else 999
        db_ok, db_message = self.store.quick_check()
        hub = self.hub.stats()
        dashboard_up = self._port_available()
        records = [
            HealthRecord(component="logging", status="down" if failures.get("logging", 0) > 10 else "degraded" if failures.get("logging", 0) else "healthy", checked_at=now, details={"failures": failures.get("logging", 0)}),
            HealthRecord(component="metrics", status="down" if age > self.interval_seconds * 6 else "degraded" if age > self.interval_seconds * 2 else "healthy", checked_at=now, details={"collection_age_seconds": age, "failures": failures.get("metrics", 0)}),
            HealthRecord(component="tracing", status="degraded" if failures.get("tracing", 0) else "healthy", checked_at=now, details={"failures": failures.get("tracing", 0)}),
            HealthRecord(component="storage", status="healthy" if db_ok else "down", checked_at=now, details={"quick_check": db_message, **self.store.storage_stats()}),
            HealthRecord(component="database", status="healthy" if db_ok else "down", checked_at=now, details={"engine": "sqlite", "quick_check": db_message}),
            HealthRecord(component="events", status="degraded" if hub["dead"] or hub["backpressure"] else "healthy", checked_at=now, details=hub),
            HealthRecord(component="queue", status="degraded" if hub["pending"] > 100 or hub["queue_depth"] > 100 else "healthy", checked_at=now, details=hub),
            HealthRecord(component="communication", status="healthy" if dashboard_up else "degraded", checked_at=now, details={"dashboard_port": self._dashboard_port(), "last_node_ingest": self._last_node_ingest.isoformat() if self._last_node_ingest else None}),
            HealthRecord(component="collector", status="healthy" if self._thread and self._thread.is_alive() else "down", checked_at=now, details={"interval_seconds": self.interval_seconds, "cycles": self._cycles}),
            HealthRecord(component="retention", status="healthy" if self._last_maintenance else "degraded", checked_at=now, details={"last_run": self._last_maintenance.isoformat() if self._last_maintenance else None, "retention_days": self.store.retention_days}),
        ]
        for record in records:
            self.store.upsert_health(record)

    def _port_available(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self._dashboard_port()), timeout=0.25):
                return True
        except OSError:
            return False

    def _dashboard_port(self) -> int:
        from config import config
        return config.observability_dashboard_port

    def record_request(self, method: str, route: str, status: int, duration_ms: float) -> None:
        with self._metrics_lock:
            self._requests.append((datetime.now(UTC), duration_ms, status))
        if status >= 500:
            self.publish_event(
                "api.request_failed", source="api", severity="error", component_id="api",
                payload={"method": method, "route": route, "status": status, "duration_ms": duration_ms},
            )

    @contextmanager
    def span(
        self,
        name: str,
        *,
        component_id: str = "",
        kind: str = "internal",
        trace_id: str = "",
        parent_span_id: str = "",
        operation_id: str = "",
        correlation_id: str = "",
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[SpanRecord]:
        started_at = datetime.now(UTC)
        started = time.perf_counter()
        with span_context(
            name,
            component_id=component_id,
            trace_id=trace_id,
            parent_span_id=parent_span_id,
            operation_id=operation_id,
            correlation_id=correlation_id,
        ) as context:
            record = SpanRecord(
                span_id=context.span_id, trace_id=context.trace_id, parent_span_id=context.parent_span_id,
                operation_id=context.operation_id, component_id=context.component_id, name=name,
                kind=kind, start_time=started_at, attributes=attributes or {},
            )
            try:
                yield record
            except Exception as exc:
                record.status = "error"
                record.error = str(exc)
                raise
            else:
                record.status = "ok"
            finally:
                record.end_time = datetime.now(UTC)
                record.duration_ms = (time.perf_counter() - started) * 1000
                self.store.save_span(record)

    def publish_event(
        self,
        event_type: str,
        *,
        source: str = "",
        severity: str = "info",
        payload: dict[str, Any] | None = None,
        event_id: str = "",
        correlation_id: str = "",
        trace_id: str = "",
        operation_id: str = "",
        component_id: str = "",
        source_ref: str = "",
    ) -> bool:
        context = current_context()
        return self.hub.publish(EventRecord(
            event_id=event_id,
            source=source or context.component_id,
            event_type=event_type,
            severity=severity,
            payload=payload or {},
            correlation_id=correlation_id or context.correlation_id,
            trace_id=trace_id or context.trace_id,
            operation_id=operation_id or context.operation_id,
            component_id=component_id or context.component_id,
            source_ref=source_ref,
        ))

    def ingest_node(self, kind: str, payload: dict[str, Any]) -> bool:
        if kind == "metric":
            return self._ingest_node_metric(payload)
        if kind == "event":
            return self._ingest_node_event(payload)
        return False

    def _ingest_node_metric(self, payload: dict[str, Any]) -> bool:
        mappings = {
            "cpu": ("node.cpu.percent", "percent"),
            "mem": ("node.memory.percent", "percent"),
            "procs": ("node.process.count", "count"),
            "conns": ("node.connection.count", "count"),
            "surprise": ("node.surprise.bits", "bits"),
        }
        samples: list[MetricSample] = []
        for key, (name, unit) in mappings.items():
            if key not in payload:
                continue
            try:
                value = float(payload[key])
            except (TypeError, ValueError):
                continue
            if math.isfinite(value):
                samples.append(MetricSample(name=name, value=value, unit=unit, component_id="node-agent", source_ref=f"node.metric:{payload.get('id', '')}"))
        for disk in payload.get("disks", [])[:20] if isinstance(payload.get("disks", []), list) else []:
            if not isinstance(disk, dict):
                continue
            for key, name, unit in (("used", "node.disk.used_bytes", "bytes"), ("free", "node.disk.free_bytes", "bytes"), ("pct", "node.disk.used_percent", "percent")):
                try:
                    value = float(disk.get(key, 0))
                except (TypeError, ValueError):
                    continue
                if math.isfinite(value):
                    samples.append(MetricSample(name=name, value=value, unit=unit, component_id="node-agent", labels={"mount": str(disk.get("mount", ""))[:200]}, source_ref=f"node.metric:{payload.get('id', '')}"))
        self._last_node_ingest = datetime.now(UTC)
        return self.store.save_metrics(samples) == len(samples) and bool(samples)

    def _ingest_node_event(self, payload: dict[str, Any]) -> bool:
        level = str(payload.get("level", "info")).lower()
        level = {"warn": "warning", "fatal": "critical"}.get(level, level)
        if level not in ("debug", "info", "warning", "error", "critical"):
            level = "info"
        source = str(payload.get("source", "node-agent"))[:200]
        metadata = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        event_key = str(payload.get("id") or hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest())[:160]
        event_id = f"node:{event_key}"
        log_record = LogRecord(
            log_id=f"node-log:{event_key}", timestamp=payload.get("at", datetime.now(UTC)),
            component_id="node-agent", component_name=f"node.{source}", severity=level,
            event_id=event_id, event_type="node.event", message=str(payload.get("message", ""))[:16000],
            context=metadata, source_ref=f"node.events:{event_key}", metadata=metadata,
        )
        saved_log = self.store.save_log(log_record)
        saved_event = self.store.get_event(event_id) is not None or self.publish_event(
            f"node.{source}", source=f"node.{source}", severity=level,
            payload=payload, event_id=event_id,
            component_id="node-agent", source_ref=f"node.events:{event_key}",
        )
        if not saved_event:
            saved_event = self.store.get_event(event_id) is not None
        agent = str(metadata.get("agent", source))
        action = str(metadata.get("action", "event"))
        with self._metrics_lock:
            self._node_counts[(agent[:100], action[:100])] += 1
            self._last_node_ingest = datetime.now(UTC)
        return saved_log and saved_event

    def record_failure(self, component: str, exc: Exception | None = None) -> None:
        self._pipeline_failures[component] += 1
        self.store.record_failure(component)
        now = time.monotonic()
        if now - self._last_fallback > 30:
            self._last_fallback = now
            message = f"Observability failure in {component}"
            if exc:
                message += f": {str(exc)[:500]}"
            print(message, file=sys.stderr)

    def overview(self) -> dict[str, Any]:
        hub = self.hub.stats()
        db_ok, db_message = self.store.quick_check()
        return {
            "started": self._started,
            "collected_at": self._last_collection.isoformat() if self._last_collection else None,
            "metrics": self.store.latest_metrics(),
            "health": self.store.get_health(),
            "events": hub,
            "database": {"engine": "sqlite", "available": db_ok, "detail": db_message, "path": str(self.db_path)},
            "storage": self.store.storage_stats(),
            "counts": self.store.counts(),
            "cursors": self.store.latest_cursors(),
            "pipeline_failures": dict(self._pipeline_failures),
        }


_service: ObservabilityService | None = None
_service_lock = threading.Lock()


def get_service(db_path: Path | None = None) -> ObservabilityService:
    global _service
    with _service_lock:
        if _service is None:
            _service = ObservabilityService(db_path=db_path)
        return _service


def reset_service() -> None:
    global _service
    with _service_lock:
        if _service is not None:
            _service.close()
        _service = None
