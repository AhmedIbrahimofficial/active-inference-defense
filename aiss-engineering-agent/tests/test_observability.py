"""Isolated verification for the Unified Observability Layer."""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from observability.context import current_context, parse_traceparent
from observability.hub import EventHub
from observability.incident_bridge import ObservabilityIncidentBridge
from observability.logging_handler import ObservabilityLogHandler
from observability.middleware import ObservabilityMiddleware
from observability.models import EventRecord, HealthRecord, LogRecord, MetricSample
from observability.service import ObservabilityService
from observability.store import ObservabilityStore


def wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


@pytest.fixture
def obs_store(tmp_path):
    store = ObservabilityStore(tmp_path / "obs.db", archive_dir=tmp_path / "archives")
    yield store
    store.close()


def test_logs_filter_persist_and_redact(obs_store):
    record = LogRecord(
        component_id="api", severity="error", operation_id="op-1", trace_id="trace-1",
        message="login failed password=hunter2", context={"api_key": "secret-value", "access_key": "access", "secret_key": "secret", "aws_secret_access_key": "aws"},
        metadata={"nested": {"Authorization": "Bearer abc.def.ghi"}},
    )
    assert obs_store.save_log(record)
    records = obs_store.query_logs(operation_id="op-1", search="login")
    assert len(records) == 1
    assert "hunter2" not in records[0]["message"]
    assert records[0]["context"]["api_key"] == "[REDACTED]"
    assert records[0]["context"]["access_key"] == "[REDACTED]"
    assert records[0]["context"]["secret_key"] == "[REDACTED]"
    assert records[0]["context"]["aws_secret_access_key"] == "[REDACTED]"
    assert records[0]["metadata"]["nested"]["Authorization"] == "[REDACTED]"
    assert not obs_store.query_logs(severity="debug")


def test_metrics_reject_non_finite_and_keep_latest_per_series(obs_store):
    assert obs_store.save_metric(MetricSample(name="cpu", value=10, component_id="api"))
    assert obs_store.save_metric(MetricSample(name="cpu", value=20, component_id="api"))
    with pytest.raises(ValueError):
        MetricSample(name="cpu", value=float("nan"))
    latest = [row for row in obs_store.latest_metrics() if row["name"] == "cpu"]
    assert len(latest) == 1
    assert latest[0]["value"] == 20


def test_stream_uses_independent_cursors_and_health_updates(obs_store):
    obs_store.save_log(LogRecord(message="one"))
    obs_store.save_metric(MetricSample(name="cpu", value=1))
    obs_store.upsert_health(HealthRecord(component="api", status="healthy"))
    first = obs_store.stream_since(limit=10)
    assert first["cursors"]["log_seq"] > 0
    assert first["cursors"]["metric_seq"] > 0
    second = obs_store.stream_since(**first["cursors"], limit=10)
    assert not second["logs"] and not second["metrics"]
    obs_store.upsert_health(HealthRecord(component="api", status="degraded"))
    third = obs_store.stream_since(health_seq=second["cursors"]["health_seq"])
    assert third["health"][0]["status"] == "degraded"


def test_archive_prunes_old_logs_to_gzip(obs_store):
    old = LogRecord(timestamp=datetime.now(UTC) - timedelta(days=20), message="old log")
    obs_store.save_log(old)
    result = obs_store.archive_and_prune()
    assert result["logs_archived"] == 1
    assert obs_store.query_logs() == []
    archives = list(obs_store.archive_dir.glob("*.jsonl.gz"))
    assert len(archives) == 1
    with gzip.open(archives[0], "rt", encoding="utf-8") as handle:
        assert "old log" in handle.read()


def test_delivered_tombstones_survive_until_source_event_is_pruned(obs_store):
    hub = EventHub(obs_store)
    hub.subscribe("worker", lambda event: None)
    hub.start()
    try:
        hub.publish(EventRecord(event_id="retained", event_type="test"))
        assert wait_for(lambda: hub.stats()["delivered"] == 1)
    finally:
        hub.close()
    old_delivery = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    obs_store._write("UPDATE obs_deliveries SET delivered_at=?", (old_delivery,))
    obs_store.archive_and_prune()
    assert obs_store._rows("SELECT status FROM obs_deliveries WHERE event_id='retained'")[0]["status"] == "delivered"

    old_event = (datetime.now(UTC) - timedelta(days=20)).isoformat()
    obs_store._write("UPDATE obs_events SET timestamp=? WHERE event_id='retained'", (old_event,))
    obs_store.archive_and_prune()
    assert obs_store.get_event("retained") is None
    assert obs_store._rows("SELECT seq FROM obs_deliveries WHERE event_id='retained'") == []


def test_hub_retries_then_delivers_in_order(obs_store):
    hub = EventHub(obs_store, max_attempts=3, retry_base_seconds=0.1)
    delivered = []
    attempts = []

    def handler(event):
        attempts.append(event.event_id)
        if attempts.count("one") == 1:
            raise RuntimeError("temporary")
        delivered.append(event.event_id)

    hub.subscribe("worker", handler)
    hub.start()
    try:
        assert hub.publish(EventRecord(event_id="one", event_type="test"))
        assert hub.publish(EventRecord(event_id="two", event_type="test"))
        assert wait_for(lambda: hub.stats()["delivered"] == 2)
        assert delivered == ["one", "two"]
        assert attempts == ["one", "one", "two"]
        assert hub.stats()["retried"] == 1
    finally:
        hub.close()


def test_hub_worker_survives_unexpected_delivery_error(obs_store):
    hub = EventHub(obs_store)
    delivered = []
    hub.subscribe("worker", delivered.append)
    original_process = hub._process
    calls = 0

    def flaky_process(delivery_seq):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient worker failure")
        return original_process(delivery_seq)

    hub._process = flaky_process
    hub.start()
    try:
        hub.publish(EventRecord(event_id="survives", event_type="test"))
        assert wait_for(lambda: len(delivered) == 1)
        assert hub._thread is not None and hub._thread.is_alive()
    finally:
        hub.close()


def test_hub_dead_letter_and_manual_retry(obs_store):
    hub = EventHub(obs_store, max_attempts=1)
    hub.subscribe("worker", lambda event: (_ for _ in ()).throw(RuntimeError("down")))
    hub.start()
    try:
        hub.publish(EventRecord(event_id="failed", event_type="test"))
        assert wait_for(lambda: hub.stats()["dead"] == 1)
        rows = obs_store._rows("SELECT * FROM obs_deliveries")
        assert rows[0]["status"] == "dead"
        assert "down" in rows[0]["last_error"]
        assert hub.retry_dead() == 1
    finally:
        hub.close()


def test_hub_recovers_missing_delivery_after_restart(obs_store):
    hub = EventHub(obs_store)
    hub.subscribe("worker", lambda event: None)
    hub.publish(EventRecord(event_id="recover-me", event_type="test"))
    hub.close()

    recovered = EventHub(obs_store)
    delivered = []
    recovered.subscribe("worker", delivered.append)
    recovered.start()
    try:
        assert wait_for(lambda: len(delivered) == 1)
        assert delivered[0].event_id == "recover-me"
    finally:
        recovered.close()


def test_hub_deduplicates_and_recovers_from_backpressure(obs_store):
    hub = EventHub(obs_store, queue_size=1)
    delivered = []
    hub.subscribe("worker", delivered.append)
    for index in range(5):
        hub.publish(EventRecord(event_id=f"event-{index}", event_type="test"))
    assert not hub.publish(EventRecord(event_id="event-0", event_type="test"))
    assert hub.stats()["backpressure"] > 0
    assert hub.stats()["pending"] == 5
    hub.start()
    try:
        assert wait_for(lambda: len(delivered) == 5)
        assert len({event.event_id for event in delivered}) == 5
    finally:
        hub.close()


def test_actionable_failure_creates_one_correlated_incident_without_repair(obs_store, tmp_path):
    from orchestrator import EngineeringOrchestrator

    hub = EventHub(obs_store)
    bridge = ObservabilityIncidentBridge(obs_store.db_path, project_root=tmp_path)
    bridge.attach(hub)
    hub.start()
    orchestrator = EngineeringOrchestrator(obs_store.db_path, project_root=tmp_path)
    try:
        hub.publish(EventRecord(event_id="node-info", event_type="node.runtime", severity="info"))
        event = EventRecord(
            event_id="api-failure",
            event_type="api.request_failed",
            severity="error",
            correlation_id="correlation-1",
            trace_id="trace-1",
            operation_id="operation-1",
            payload={"method": "POST", "route": "/api/example", "status": 500},
            source_ref="api.request:operation-1",
        )
        hub.publish(event)
        assert wait_for(lambda: len(orchestrator.get_incidents()) == 1)
        incident = orchestrator.get_incidents()[0]
        assert incident["state"] == "detected"
        assert not incident["plan_id"] and not incident["patch_id"]
        assert not incident["snapshot_id"] and not incident["approval_id"]
        metadata = json.loads(incident["metadata"])
        assert metadata["observability_event"]["event_id"] == "api-failure"
        assert metadata["observability_event"]["correlation_id"] == "correlation-1"
        assert metadata["evidence_ref"] == "api.request:operation-1"
        assert metadata["automatic_repair"] is False
        assert metadata["repair_authorization"] == "required"
        stages = orchestrator.get_stages(incident["incident_id"])
        assert [stage["stage_name"] for stage in stages] == ["detection"]
        assert json.loads(stages[0]["input_refs"]) == ["api.request:operation-1"]
        assert bridge.handle(event) == (incident["incident_id"], False)
        assert len(orchestrator.get_incidents()) == 1
    finally:
        orchestrator.close()
        hub.close()
        bridge.close()


def test_incident_bridge_recovers_failure_that_predates_subscription(obs_store, tmp_path):
    from orchestrator import EngineeringOrchestrator

    first_hub = EventHub(obs_store)
    assert first_hub.publish(EventRecord(
        event_id="recoverable-runtime-failure",
        event_type="node.runtime",
        severity="critical",
        payload={"message": "worker crashed"},
    ))
    first_hub.close()

    recovered_hub = EventHub(obs_store)
    bridge = ObservabilityIncidentBridge(obs_store.db_path, project_root=tmp_path)
    bridge.attach(recovered_hub)
    recovered_hub.start()
    orchestrator = EngineeringOrchestrator(obs_store.db_path, project_root=tmp_path)
    try:
        assert wait_for(lambda: len(orchestrator.get_incidents()) == 1)
        incident = orchestrator.get_incidents()[0]
        assert "worker crashed" in incident["description"]
        assert json.loads(incident["metadata"])["observability_event"]["event_id"] == "recoverable-runtime-failure"
    finally:
        orchestrator.close()
        recovered_hub.close()
        bridge.close()


def test_service_start_creates_incident_for_real_request_failure(tmp_path):
    service = ObservabilityService(tmp_path / "service.db", interval_seconds=60, archive_dir=tmp_path / "archive")
    try:
        service.start()
        service.record_request("GET", "/api/broken", 503, 4.0)
        assert wait_for(lambda: bool(service.store._rows(
            "SELECT incident_id FROM engineering_incidents WHERE source='observability:api'"
        )))
    finally:
        service.close()


def test_context_is_async_safe_and_nested():
    from observability.context import bind_context, span_context

    with bind_context(trace_id="trace", operation_id="operation", correlation_id="correlation"):
        with span_context("outer", component_id="api") as outer:
            with span_context("inner", component_id="db") as inner:
                assert inner.trace_id == "trace"
                assert inner.parent_span_id == outer.span_id
                assert inner.operation_id == "operation"
            assert current_context().span_id == outer.span_id


def test_traceparent_validation():
    trace_id, span_id = parse_traceparent("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
    assert trace_id == "0123456789abcdef0123456789abcdef"
    assert span_id == "0123456789abcdef"
    assert parse_traceparent("bad") == ("", "")
    assert parse_traceparent("00-00000000000000000000000000000000-0123456789abcdef-01") == ("", "")


def test_service_collects_real_system_database_and_request_metrics(tmp_path):
    service = ObservabilityService(tmp_path / "service.db", interval_seconds=60, archive_dir=tmp_path / "archive")
    try:
        service.collect_once()
        service.record_request("GET", "/health", 200, 12.5)
        service.record_request("GET", "/error", 500, 25.0)
        service.collect_once()
        names = {row["name"] for row in service.store.latest_metrics()}
        assert {"system.cpu.percent", "process.memory.rss_bytes", "database.available", "http.requests", "http.errors"} <= names
        assert {row["component"] for row in service.store.get_health()} >= {"logging", "metrics", "tracing", "storage", "database", "events", "queue", "communication", "collector"}
        assert service.store.quick_check() == (True, "ok")
    finally:
        service.close()


def test_service_unnamed_events_receive_distinct_durable_ids(tmp_path):
    service = ObservabilityService(tmp_path / "service.db", interval_seconds=60, archive_dir=tmp_path / "archive")
    try:
        assert service.publish_event("runtime.test", severity="info")
        assert service.publish_event("runtime.test", severity="info")
        events = service.store.query_events(event_type="runtime.test")
        assert len(events) == 2
        assert len({event["event_id"] for event in events}) == 2
    finally:
        service.close()


def test_service_nested_spans_and_node_ingestion_are_redacted(tmp_path):
    service = ObservabilityService(tmp_path / "service.db", interval_seconds=60, archive_dir=tmp_path / "archive")
    try:
        with service.span("outer", component_id="api") as outer:
            with service.span("database", component_id="db", attributes={"token": "private"}):
                pass
        spans = service.store.get_trace(outer.trace_id)
        assert len(spans) == 2
        child = next(row for row in spans if row["name"] == "database")
        assert child["parent_span_id"] == outer.span_id
        assert child["attributes"]["token"] == "[REDACTED]"

        assert service.ingest_node("metric", {"cpu": 12.5, "mem": float("nan")})
        assert service.ingest_node("event", {"id": "node-1", "message": "password=abc", "meta": {"token": "secret"}})
        assert service.ingest_node("event", {"id": "node-1", "message": "password=abc", "meta": {"token": "secret"}})
        logs = service.store.query_logs(component="node-agent")
        assert len(logs) == 1
        assert logs[0]["message"] == "password=[REDACTED]"
        assert logs[0]["context"]["token"] == "[REDACTED]"
        events = service.store.query_events(event_type="node.node-agent")
        assert len(events) == 1
        assert events[0]["payload"]["meta"]["token"] == "[REDACTED]"
    finally:
        service.close()


def test_python_logging_handler_captures_context_without_secrets(obs_store):
    handler = ObservabilityLogHandler(obs_store)
    logger = logging.getLogger("test.observability.redaction")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        from observability.context import bind_context
        with bind_context(operation_id="operation", component_id="test"):
            logger.info("authorization failed", extra={"metadata": {"password": "secret"}})
        rows = obs_store.query_logs(search="observability.redaction")
        assert rows[0]["operation_id"] == "operation"
        assert rows[0]["metadata"]["password"] == "[REDACTED]"
    finally:
        logger.removeHandler(handler)
        handler.close()


def test_logging_handler_does_not_recurse_when_persistence_fails():
    class FailingStore:
        def save_log(self, record):
            logging.getLogger("observability.store").debug("persistence failed")
            return False

    failures = []
    handler = ObservabilityLogHandler(FailingStore(), lambda component: failures.append(component))
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        logging.getLogger("test.observability.failure").info("cannot persist")
        assert failures == ["logging"]
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)
        handler.close()


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    import udl.auth as auth
    monkeypatch.setattr(auth, "_UDL_API_KEY", "test-observability-key")
    from observability.api import router
    import observability.api as observability_api

    service = ObservabilityService(tmp_path / "api.db", interval_seconds=60, archive_dir=tmp_path / "archives")
    monkeypatch.setattr(observability_api, "_service", lambda: service)
    service.collect_once()
    app = FastAPI()
    app.include_router(router)
    app = ObservabilityMiddleware(app, service)
    client = TestClient(app, headers={"X-AISS-UDL-Key": "test-observability-key"})
    yield client, service
    client.close()
    service.close()


def test_api_auth_overview_and_trace_header(api_client):
    client, service = api_client
    assert client.get("/api/engineering/observability/overview", headers={"X-AISS-UDL-Key": ""}).status_code == 401
    response = client.get("/api/engineering/observability/overview", headers={"traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"})
    assert response.status_code == 200
    assert response.headers["x-aiss-trace-id"] == "0123456789abcdef0123456789abcdef"
    assert response.json()["database"]["available"] is True
    assert service.store.list_traces()


def test_api_ingest_filters_and_operation_lookup(api_client):
    client, service = api_client
    response = client.post("/api/engineering/observability/ingest", json={
        "kind": "event", "payload": {"id": "api-event", "message": "token=hidden", "meta": {"secret": "hidden"}},
    })
    assert response.status_code == 200, response.text
    logs = client.get("/api/engineering/observability/logs", params={"component": "node-agent"}).json()["logs"]
    assert "hidden" not in logs[0]["message"]
    assert client.post("/api/engineering/observability/ingest", content="not-json").status_code == 400
    assert client.post("/api/engineering/observability/ingest", json={"kind": "other", "payload": {}}).status_code == 400


async def test_api_sse_emits_reconnectable_data(api_client):
    from observability.api import _stream_events

    client, service = api_client
    cursors = service.store.latest_cursors()
    service.publish_event("sse.test", source="test")
    generator = _stream_events(service, cursors)
    try:
        first = await asyncio.wait_for(anext(generator), timeout=2)
        assert first.startswith("event: events\n")
        assert "sse.test" in first
    finally:
        await generator.aclose()
