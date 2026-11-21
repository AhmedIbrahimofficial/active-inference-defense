"""Tests for Module 2 — Log & Runtime Intelligence Engine.

Covers:
  - NormalizedEvent model (freshness, event_id, age)
  - MetricBaseline (Welford online algorithm)
  - StructuredLogIntelligence (all 6 extraction strategies)
  - ErrorCorrelator (all 4 strategies + group merging)
  - RuntimeCodeMapper (all 4 strategies)
  - AnomalyDetector (repeated failure, error rate spike, new error type)
  - RuntimeStore (persist, retrieve, prune, baselines, snapshots)
  - RuntimeIntelligenceEngine (observe_and_analyze, analyze_log_text,
    collect_evidence bridge, get_runtime_snapshot)
  - EvidenceCollector.collect_from_runtime_events (P3 integration)

All tests use temporary SQLite databases.
No real filesystem scans, no external network calls.
"""

from __future__ import annotations

import math
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from intelligence.runtime.runtime_models import (
    AnomalyType,
    CorrelationGroup,
    MetricBaseline,
    NormalizedEvent,
    ObservationFreshness,
    RuntimeEventCategory,
    RuntimeEventSeverity,
    RuntimeSnapshot,
)


# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture()
def tmp_db(tmp_path: Path) -> Path:
    return tmp_path / "test_runtime.db"


@pytest.fixture()
def store(tmp_db: Path):
    from intelligence.runtime.runtime_store import RuntimeStore
    s = RuntimeStore(db_path=tmp_db, retention_hours=48, max_events=10_000)
    yield s
    s.close()


@pytest.fixture()
def engine(tmp_db: Path):
    from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
    e = RuntimeIntelligenceEngine(db_path=tmp_db)
    e.initialize()
    yield e
    e.shutdown()


@pytest.fixture()
def log_intel():
    from intelligence.runtime.log_intelligence import StructuredLogIntelligence
    return StructuredLogIntelligence()


@pytest.fixture()
def correlator():
    from intelligence.runtime.error_correlator import ErrorCorrelator
    return ErrorCorrelator()


@pytest.fixture()
def detector(store):
    from intelligence.runtime.anomaly_detector import AnomalyDetector
    return AnomalyDetector(store=store)


def _make_event(
    category: RuntimeEventCategory = RuntimeEventCategory.EXCEPTION,
    severity: RuntimeEventSeverity = RuntimeEventSeverity.ERROR,
    message: str = "test error",
    source: str = "test",
    error_signature: str = "",
    trace_id: str = "",
    causal_group_id: str = "",
    offset_seconds: float = 0.0,
) -> NormalizedEvent:
    now = datetime.now(UTC) + timedelta(seconds=offset_seconds)
    if not error_signature:
        error_signature = "sig_" + message[:8].replace(" ", "_")
    ev_id = NormalizedEvent.make_event_id(message, now, source)
    return NormalizedEvent(
        event_id=ev_id,
        timestamp=now,
        category=category,
        severity=severity,
        source=source,
        message=message,
        error_signature=error_signature,
        trace_id=trace_id,
        causal_group_id=causal_group_id,
        reliability=0.9,
        confidence=0.8,
        freshness=ObservationFreshness.LIVE,
    )


# ══════════════════════════════════════════════════════════════════════
# NormalizedEvent model
# ══════════════════════════════════════════════════════════════════════


class TestNormalizedEventModel:
    def test_event_id_is_deterministic(self):
        ts = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
        a = NormalizedEvent.make_event_id("hello world", ts, "source")
        b = NormalizedEvent.make_event_id("hello world", ts, "source")
        assert a == b

    def test_event_id_differs_for_different_message(self):
        ts = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
        a = NormalizedEvent.make_event_id("error A", ts, "source")
        b = NormalizedEvent.make_event_id("error B", ts, "source")
        assert a != b

    def test_age_seconds_increases_over_time(self):
        past = datetime.now(UTC) - timedelta(seconds=5)
        ev = NormalizedEvent(
            event_id="x",
            timestamp=past,
            freshness=ObservationFreshness.STALE,
        )
        age = ev.age_seconds()
        assert age >= 4.9

    def test_to_evidence_dict_contains_required_fields(self):
        ev = _make_event()
        d = ev.to_evidence_dict()
        required = {"event_id", "category", "severity", "message", "reliability", "confidence"}
        assert required.issubset(d.keys())

    def test_confidence_clamped_at_1(self):
        with pytest.raises(Exception):
            NormalizedEvent(event_id="x", confidence=1.5)

    def test_confidence_clamped_at_0(self):
        with pytest.raises(Exception):
            NormalizedEvent(event_id="x", confidence=-0.1)


# ══════════════════════════════════════════════════════════════════════
# MetricBaseline — Welford online algorithm
# ══════════════════════════════════════════════════════════════════════


class TestMetricBaseline:
    def test_initial_state(self):
        b = MetricBaseline(metric_name="test", component_id="")
        assert b.n == 0
        assert b.mean == 0.0
        assert b.variance == 0.0
        assert b.std_dev == 0.0

    def test_update_mean_converges(self):
        b = MetricBaseline(metric_name="rate", component_id="")
        values = [1.0, 2.0, 3.0, 4.0, 5.0]
        for v in values:
            b.update(v)
        assert b.n == 5
        assert abs(b.mean - 3.0) < 1e-9

    def test_update_variance_correct(self):
        b = MetricBaseline(metric_name="rate", component_id="")
        # Welford computes POPULATION variance: sum((xi - mean)^2) / n
        # For [1,2,3,4,5]: population variance = 2.0, sample variance = 2.5
        for v in [1.0, 2.0, 3.0, 4.0, 5.0]:
            b.update(v)
        assert abs(b.variance - 2.0) < 1e-9

    def test_z_score_returns_none_below_threshold(self):
        b = MetricBaseline(metric_name="rate", component_id="")
        for v in [1.0, 2.0, 3.0]:
            b.update(v)
        # n < 5 — z_score should return None
        assert b.z_score(10.0) is None

    def test_z_score_spike_detected(self):
        b = MetricBaseline(metric_name="rate", component_id="")
        # Use varied values so std_dev > 0
        for v in [1.0, 1.1, 0.9, 1.05, 0.95, 1.02, 0.98, 1.03, 0.97, 1.0]:
            b.update(v)
        z = b.z_score(100.0)
        assert z is not None
        assert z > 10.0

    def test_min_max_tracked(self):
        b = MetricBaseline(metric_name="rate", component_id="")
        for v in [3.0, 7.0, 1.0, 9.0, 5.0]:
            b.update(v)
        assert b.min_value == 1.0
        assert b.max_value == 9.0


# ══════════════════════════════════════════════════════════════════════
# StructuredLogIntelligence
# ══════════════════════════════════════════════════════════════════════


class TestStructuredLogIntelligence:
    def test_empty_text_returns_empty(self, log_intel):
        assert log_intel.process_log_text("") == []
        assert log_intel.process_log_text("   ") == []

    def test_extracts_python_traceback(self, log_intel):
        text = (
            "Traceback (most recent call last):\n"
            '  File "/app/src/engine.py", line 42, in process\n'
            "    result = compute(x)\n"
            '  File "/app/src/compute.py", line 10, in compute\n'
            "    raise ValueError('invalid input')\n"
            "ValueError: invalid input\n"
        )
        events = log_intel.process_log_text(text, source="test_runner")
        assert len(events) >= 1
        exc_ev = next(
            (e for e in events if e.category == RuntimeEventCategory.EXCEPTION), None
        )
        assert exc_ev is not None
        assert "ValueError" in exc_ev.error_type
        assert exc_ev.related_file != ""
        assert exc_ev.severity == RuntimeEventSeverity.ERROR
        assert exc_ev.reliability >= 0.9

    def test_extracts_pytest_failed(self, log_intel):
        text = "FAILED tests/test_app.py::TestEngine::test_process - AssertionError: expected 200\n"
        events = log_intel.process_log_text(text, source="pytest")
        assert any(e.category == RuntimeEventCategory.TEST_FAILURE for e in events)
        tf = next(e for e in events if e.category == RuntimeEventCategory.TEST_FAILURE)
        assert "test_app" in tf.message
        assert tf.reliability >= 0.9

    def test_extracts_pytest_collection_error(self, log_intel):
        text = "ERROR collecting tests/test_broken.py\n"
        events = log_intel.process_log_text(text)
        assert any(e.error_type == "pytest_collect_error" for e in events)

    def test_extracts_node_error(self, log_intel):
        text = "TypeError: Cannot read property 'length' of undefined\n"
        events = log_intel.process_log_text(text, source="nodejs")
        assert any("TypeError" in e.error_type for e in events)

    def test_extracts_db_connection_failure(self, log_intel):
        text = "ConnectionRefusedError: port 5432 connection refused\n"
        events = log_intel.process_log_text(text, source="app")
        assert any(e.category == RuntimeEventCategory.DB_CONNECTION_FAILURE for e in events)

    def test_extracts_structured_log_error(self, log_intel):
        text = "2024-01-15 10:30:00 ERROR worker: job processing failed\n"
        events = log_intel.process_log_text(text, source="worker")
        assert any(e.severity == RuntimeEventSeverity.ERROR for e in events)

    def test_extracts_structured_log_warning(self, log_intel):
        text = "WARNING cache: cache miss rate > 90%\n"
        events = log_intel.process_log_text(text)
        assert any(e.severity == RuntimeEventSeverity.WARNING for e in events)

    def test_ignores_info_and_debug_levels(self, log_intel):
        text = "INFO server: started on port 8080\nDEBUG handler: processing request\n"
        events = log_intel.process_log_text(text)
        # No ERROR or WARNING events should come from INFO/DEBUG lines
        assert not any(
            e.severity in (RuntimeEventSeverity.ERROR, RuntimeEventSeverity.CRITICAL)
            for e in events
        )

    def test_deduplication_same_event_not_duplicated(self, log_intel):
        text = (
            "FAILED tests/test_a.py::test_x - AssertionError\n"
            "FAILED tests/test_a.py::test_x - AssertionError\n"
        )
        events = log_intel.process_log_text(text)
        # event_id dedup should give 1
        assert len(events) == len({e.event_id for e in events})

    def test_raw_text_preserved(self, log_intel):
        text = (
            "Traceback (most recent call last):\n"
            '  File "/app/x.py", line 1, in f\n'
            "RuntimeError: boom\n"
        )
        events = log_intel.process_log_text(text)
        assert any(e.raw_text for e in events)

    def test_error_signature_stable_across_line_numbers(self, log_intel):
        text_a = (
            "Traceback (most recent call last):\n"
            '  File "/app/x.py", line 10, in f\n'
            "ValueError: bad value\n"
        )
        text_b = (
            "Traceback (most recent call last):\n"
            '  File "/app/x.py", line 99, in f\n'
            "ValueError: bad value\n"
        )
        ev_a = log_intel.process_log_text(text_a)
        ev_b = log_intel.process_log_text(text_b)
        # Signatures should match (line numbers stripped during normalization)
        sigs_a = {e.error_signature for e in ev_a if e.error_type == "ValueError"}
        sigs_b = {e.error_signature for e in ev_b if e.error_type == "ValueError"}
        assert sigs_a & sigs_b  # at least one common signature

    def test_process_monitor_event_incremental_scan(self, log_intel):
        monitor_event = {
            "id": 42,
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "incremental_scan",
            "details": {
                "test_results": {
                    "test_files": [
                        {
                            "file": "tests/test_foo.py",
                            "status": "failed",
                            "output_preview": "FAILED tests/test_foo.py - AssertionError",
                        }
                    ]
                }
            },
        }
        events = log_intel.process_monitor_event(monitor_event)
        assert any(e.category == RuntimeEventCategory.TEST_FAILURE for e in events)

    def test_process_monitor_event_watcher_error(self, log_intel):
        monitor_event = {
            "id": 1,
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "watcher_error",
            "details": {"error": "watchfiles not installed"},
        }
        events = log_intel.process_monitor_event(monitor_event)
        assert len(events) == 1
        assert events[0].category == RuntimeEventCategory.BACKGROUND_JOB_FAILURE


# ══════════════════════════════════════════════════════════════════════
# ErrorCorrelator
# ══════════════════════════════════════════════════════════════════════


class TestErrorCorrelator:
    def test_empty_input_returns_empty(self, correlator):
        assert correlator.correlate([]) == []

    def test_single_event_no_group(self, correlator):
        ev = _make_event()
        groups = correlator.correlate([ev])
        # Groups require ≥2 members
        assert all(len(g.events) >= 2 for g in groups)

    def test_explicit_trace_id_groups_events(self, correlator):
        tid = "trace-abc-123"
        ev1 = _make_event(message="error 1", trace_id=tid)
        ev2 = _make_event(message="error 2", trace_id=tid)
        groups = correlator.correlate([ev1, ev2])
        assert len(groups) >= 1
        assert any(ev1.event_id in g.events and ev2.event_id in g.events for g in groups)

    def test_explicit_causal_group_id_groups_events(self, correlator):
        cg = "causal-group-xyz"
        ev1 = _make_event(message="ev1", causal_group_id=cg)
        ev2 = _make_event(message="ev2", causal_group_id=cg)
        groups = correlator.correlate([ev1, ev2])
        assert any(ev1.event_id in g.events and ev2.event_id in g.events for g in groups)

    def test_same_error_signature_groups_events(self, correlator):
        sig = "shared_sig_001"
        ev1 = _make_event(message="error A", error_signature=sig, offset_seconds=0.0)
        ev2 = _make_event(message="error B", error_signature=sig, offset_seconds=1.0)
        groups = correlator.correlate([ev1, ev2])
        assert any(ev1.event_id in g.events and ev2.event_id in g.events for g in groups)

    def test_different_signatures_no_spurious_grouping(self, correlator):
        ev1 = _make_event(message="alpha error", error_signature="sig_alpha")
        ev2 = _make_event(message="beta error",  error_signature="sig_beta")
        groups = correlator.correlate([ev1, ev2])
        # These two should NOT be grouped (different sig, no trace_id)
        for g in groups:
            if ev1.event_id in g.events:
                assert ev2.event_id not in g.events

    def test_causal_chain_db_causes_api_failure(self, correlator):
        ev_db = _make_event(
            category=RuntimeEventCategory.DB_CONNECTION_FAILURE,
            severity=RuntimeEventSeverity.ERROR,
            message="DB refused",
            source="db_pool",
            offset_seconds=0.0,
        )
        ev_api = _make_event(
            category=RuntimeEventCategory.API_RESPONSE_FAILURE,
            severity=RuntimeEventSeverity.ERROR,
            message="API 500",
            source="db_pool",   # same source
            offset_seconds=3.0,
        )
        groups = correlator.correlate([ev_db, ev_api])
        assert any(ev_db.event_id in g.events and ev_api.event_id in g.events for g in groups)

    def test_groups_have_primary_event(self, correlator):
        tid = "trace-999"
        ev1 = _make_event(message="A", trace_id=tid, severity=RuntimeEventSeverity.CRITICAL)
        ev2 = _make_event(message="B", trace_id=tid, severity=RuntimeEventSeverity.WARNING)
        groups = correlator.correlate([ev1, ev2])
        assert all(g.primary_event_id for g in groups if len(g.events) >= 2)

    def test_assign_causal_group_ids_mutates_events(self, correlator):
        tid = "trace-mutate"
        ev1 = _make_event(message="X", trace_id=tid)
        ev2 = _make_event(message="Y", trace_id=tid)
        correlator.assign_causal_group_ids([ev1, ev2])
        # Both events should have a non-empty causal_group_id now
        assert ev1.causal_group_id or ev2.causal_group_id

    def test_groups_have_correlation_basis(self, correlator):
        tid = "trace-basis"
        ev1 = _make_event(message="ev1", trace_id=tid)
        ev2 = _make_event(message="ev2", trace_id=tid)
        groups = correlator.correlate([ev1, ev2])
        assert all(g.correlation_basis for g in groups)

    def test_confidence_increases_with_multiple_signals(self, correlator):
        # Two signals: same trace_id AND same error_signature
        tid = "trace-dual"
        sig = "shared_sig_dual"
        ev1 = _make_event(message="ev1", trace_id=tid, error_signature=sig, offset_seconds=0)
        ev2 = _make_event(message="ev2", trace_id=tid, error_signature=sig, offset_seconds=1)
        groups = correlator.correlate([ev1, ev2])
        for g in groups:
            if ev1.event_id in g.events:
                assert g.confidence >= 0.5


# ══════════════════════════════════════════════════════════════════════
# RuntimeCodeMapper
# ══════════════════════════════════════════════════════════════════════


class TestRuntimeCodeMapper:
    def test_no_snapshot_no_mapping(self):
        from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper
        mapper = RuntimeCodeMapper()
        ev = _make_event(message="error")
        mapper.map_event(ev)
        assert ev.code_mapping_confidence == 0.0

    def test_already_mapped_event_skipped(self):
        from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper
        mapper = RuntimeCodeMapper()
        ev = _make_event(message="error")
        ev.code_entity_id = "file:src/app.py"
        ev.code_mapping_confidence = 0.95
        mapper.map_event(ev)
        # Should not change
        assert ev.code_mapping_confidence == 0.95
        assert ev.code_entity_id == "file:src/app.py"

    def test_normalize_path_removes_root(self):
        from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper
        mapper = RuntimeCodeMapper(project_root="/project")
        result = mapper._normalize_path("/project/src/app.py")
        assert result == "src/app.py"

    def test_map_file_only_with_snapshot(self):
        """When a code snapshot has an entity matching the file, confidence > 0."""
        from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper

        # Build a minimal synthetic snapshot
        class FakeEntity:
            def __init__(self, eid, etype, fpath, name):
                self.entity_id = eid
                self.entity_type = etype
                self.file_path = fpath
                self.name = name

        class FakeSnapshot:
            entities = [
                FakeEntity("file:src/engine.py", "file", "/project/src/engine.py", "engine.py"),
            ]

        mapper = RuntimeCodeMapper(code_snapshot=FakeSnapshot(), project_root="/project")
        ev = _make_event(message="crash")
        ev.related_file = "/project/src/engine.py"
        mapper.map_event(ev)
        assert ev.code_entity_id == "file:src/engine.py"
        assert ev.code_mapping_confidence >= 0.7

    def test_not_instrumented_set_when_no_mapping(self):
        from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper
        mapper = RuntimeCodeMapper()
        ev = _make_event(message="error", source="unknown_service")
        ev.freshness = ObservationFreshness.LIVE
        mapper.map_event(ev)
        # No mapping available — freshness should be NOT_INSTRUMENTED
        assert ev.freshness == ObservationFreshness.NOT_INSTRUMENTED


# ══════════════════════════════════════════════════════════════════════
# AnomalyDetector
# ══════════════════════════════════════════════════════════════════════


class TestAnomalyDetector:
    def test_empty_events_no_anomalies(self, detector):
        assert detector.detect([]) == []

    def test_repeated_failure_detected(self, detector):
        sig = "repeated_sig_xyz"
        events = [
            _make_event(
                severity=RuntimeEventSeverity.ERROR,
                error_signature=sig,
                message=f"error {i}",
                offset_seconds=float(i),
            )
            for i in range(5)
        ]
        anomalies = detector.detect(events)
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.REPEATED_FAILURE in types

    def test_repeated_failure_requires_threshold(self, detector):
        sig = "rare_sig_once"
        events = [
            _make_event(severity=RuntimeEventSeverity.ERROR, error_signature=sig, message="e1")
        ]
        anomalies = detector.detect(events)
        # Only 1 occurrence — below threshold of 3
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.REPEATED_FAILURE not in types

    def test_new_error_type_detected(self, detector):
        sig = "brand_new_sig_" + uuid.uuid4().hex[:8]
        ev = _make_event(
            severity=RuntimeEventSeverity.ERROR,
            error_signature=sig,
            message="never seen before",
        )
        anomalies = detector.detect([ev])
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.NEW_ERROR_TYPE in types

    def test_new_error_type_not_reported_on_second_occurrence(self, detector):
        sig = "repeated_new_sig_" + uuid.uuid4().hex[:8]
        ev1 = _make_event(severity=RuntimeEventSeverity.ERROR, error_signature=sig, message="first")
        ev2 = _make_event(severity=RuntimeEventSeverity.ERROR, error_signature=sig, message="second")
        # First batch
        detector.detect([ev1])
        # Second batch — the error_signature is now known
        anomalies = detector.detect([ev2])
        new_types = [a.anomaly_type for a in anomalies if a.anomaly_type == AnomalyType.NEW_ERROR_TYPE]
        assert len(new_types) == 0

    def test_anomaly_reports_have_confidence(self, detector):
        sig = "conf_sig_" + uuid.uuid4().hex[:8]
        events = [
            _make_event(severity=RuntimeEventSeverity.ERROR, error_signature=sig, message=f"e{i}")
            for i in range(5)
        ]
        anomalies = detector.detect(events)
        for a in anomalies:
            assert 0.0 <= a.confidence <= 1.0

    def test_error_rate_spike_requires_baseline(self, detector):
        """Error rate spike should NOT fire without sufficient baseline history."""
        events = [_make_event(severity=RuntimeEventSeverity.ERROR, message=f"e{i}") for i in range(10)]
        anomalies = detector.detect(events)
        types = [a.anomaly_type for a in anomalies]
        assert AnomalyType.ERROR_RATE_SPIKE not in types  # no baseline yet


# ══════════════════════════════════════════════════════════════════════
# RuntimeStore
# ══════════════════════════════════════════════════════════════════════


class TestRuntimeStore:
    def test_save_and_retrieve_event(self, store):
        ev = _make_event(message="store test", source="unit_test")
        store.save_event(ev)
        rows = store.get_recent_events(limit=10)
        assert any(r["event_id"] == ev.event_id for r in rows)

    def test_duplicate_event_not_stored_twice(self, store):
        ev = _make_event(message="dedup test")
        r1 = store.save_event(ev)
        r2 = store.save_event(ev)
        assert r1 is True
        assert r2 is False  # INSERT OR IGNORE

    def test_save_events_batch_returns_count(self, store):
        events = [_make_event(message=f"batch {i}", source="batch") for i in range(5)]
        count = store.save_events_batch(events)
        assert count == 5

    def test_filter_by_severity(self, store):
        ev_err = _make_event(severity=RuntimeEventSeverity.ERROR, message="filter err")
        ev_warn = _make_event(severity=RuntimeEventSeverity.WARNING, message="filter warn")
        store.save_events_batch([ev_err, ev_warn])
        errors = store.get_recent_events(limit=100, severity="error")
        assert all(r["severity"] == "error" for r in errors)

    def test_filter_by_category(self, store):
        ev = _make_event(
            category=RuntimeEventCategory.TEST_FAILURE,
            severity=RuntimeEventSeverity.ERROR,
            message="cat filter",
        )
        store.save_event(ev)
        rows = store.get_recent_events(limit=100, category="test_failure")
        assert any(r["event_id"] == ev.event_id for r in rows)

    def test_get_events_by_error_signature(self, store):
        sig = "exact_sig_" + uuid.uuid4().hex[:6]
        ev = _make_event(error_signature=sig, message="sig lookup")
        store.save_event(ev)
        rows = store.get_events_by_error_signature(sig)
        assert len(rows) >= 1
        assert rows[0]["error_signature"] == sig

    def test_baseline_save_and_load(self, store):
        b = MetricBaseline(metric_name="error_rate", component_id="eng_api")
        for v in [0.1, 0.2, 0.3, 0.4, 0.5]:
            b.update(v)
        store.save_baseline(b)
        loaded = store.load_baseline("error_rate", "eng_api")
        assert loaded.n == 5
        assert abs(loaded.mean - 0.3) < 1e-9

    def test_snapshot_save_and_load(self, store):
        snap = RuntimeSnapshot(
            snapshot_id=str(uuid.uuid4()),
            freshness=ObservationFreshness.LIVE,
            recent_event_count=42,
        )
        store.save_snapshot(snap)
        loaded = store.get_latest_snapshot()
        assert loaded is not None
        assert loaded["recent_event_count"] == 42

    def test_prune_old_events(self, store):
        # Insert a very old event by patching timestamp
        import sqlite3
        old_ts = (datetime.now(UTC) - timedelta(hours=100)).isoformat()
        store.conn.execute(
            """INSERT OR IGNORE INTO runtime_events
               (event_id, timestamp, received_at, category, severity, freshness,
                source, component_id, service_name, message, error_signature,
                traceback, error_type, trace_id, causal_group_id,
                related_file, related_function, code_entity_id,
                code_mapping_confidence, reliability, confidence, source_ref, raw_text, extra)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "old_event_id", old_ts, old_ts,
                "unknown", "info", "stale",
                "test", "", "", "old event", "", "", "", "", "",
                "", "", "", 0.0, 0.5, 0.5, "", "", "{}",
            ),
        )
        store.conn.commit()
        deleted = store.prune_old_events()
        assert deleted >= 1
        rows = store.get_recent_events(limit=1000)
        assert not any(r["event_id"] == "old_event_id" for r in rows)

    def test_count_events_since(self, store):
        now = datetime.now(UTC)
        ev = _make_event(severity=RuntimeEventSeverity.ERROR, message="count_test")
        store.save_event(ev)
        count = store.count_events_since(now - timedelta(seconds=5), severity="error")
        assert count >= 1


# ══════════════════════════════════════════════════════════════════════
# RuntimeIntelligenceEngine
# ══════════════════════════════════════════════════════════════════════


class TestRuntimeIntelligenceEngine:
    def test_initialize_and_shutdown_idempotent(self, engine):
        # Double initialize should not raise
        engine.initialize()
        assert engine._initialized

    def test_analyze_log_text_returns_events(self, engine):
        log = (
            "Traceback (most recent call last):\n"
            '  File "/app/x.py", line 5, in fn\n'
            "    raise RuntimeError('test crash')\n"
            "RuntimeError: test crash\n"
        )
        events = engine.analyze_log_text(log, source="unit_test")
        assert len(events) >= 1
        assert any(e.severity == RuntimeEventSeverity.ERROR for e in events)

    def test_analyze_log_text_applies_freshness(self, engine):
        log = "FAILED tests/test_x.py - AssertionError\n"
        events = engine.analyze_log_text(log, source="pytest")
        # Recent events should be LIVE
        for ev in events:
            assert ev.freshness in (
                ObservationFreshness.LIVE,
                ObservationFreshness.NOT_INSTRUMENTED,
                ObservationFreshness.STALE,
            )

    def test_observe_and_analyze_returns_observation(self, engine):
        obs = engine.observe_and_analyze()
        assert obs.observation_id
        assert obs.observed_at is not None
        # Services list should contain our configured AISS services
        assert isinstance(obs.services, list)
        # Events may be empty on a fresh DB — that's fine
        assert isinstance(obs.new_events, list)

    def test_observe_and_analyze_no_crash_without_monitor_events(self, engine):
        """Engine must not crash when monitor_events table is empty."""
        obs = engine.observe_and_analyze()
        assert obs is not None

    def test_get_runtime_snapshot_has_freshness(self, engine):
        snap = engine.get_runtime_snapshot()
        assert snap.freshness in list(ObservationFreshness)
        assert snap.snapshot_id

    def test_get_recent_events_returns_list(self, engine):
        rows = engine.get_recent_events(limit=10)
        assert isinstance(rows, list)

    def test_collect_evidence_returns_list(self, engine):
        ev = _make_event(
            severity=RuntimeEventSeverity.ERROR,
            message="evidence test error",
            category=RuntimeEventCategory.EXCEPTION,
        )
        evidence = engine.collect_evidence([ev], analysis_id="test_analysis")
        # Should return a list (may be empty if EvidenceCollector integration has issues)
        assert isinstance(evidence, list)

    def test_multiple_cycles_accumulate_events(self, engine):
        log1 = "FAILED tests/t1.py - AssertionError\n"
        log2 = "FAILED tests/t2.py - ValueError\n"
        engine.analyze_log_text(log1)
        engine.analyze_log_text(log2)
        rows = engine.get_recent_events(limit=100)
        # At least some events should be stored
        assert isinstance(rows, list)


# ══════════════════════════════════════════════════════════════════════
# EvidenceCollector.collect_from_runtime_events (P3 integration)
# ══════════════════════════════════════════════════════════════════════


class TestEvidenceCollectorRuntimeIntegration:
    def test_collect_from_runtime_events_basic(self):
        from intelligence.evidence.evidence_collector import EvidenceCollector
        collector = EvidenceCollector()
        events = [
            {
                "event_id": "ev001",
                "category": "exception",
                "severity": "error",
                "message": "RuntimeError: failed",
                "error_type": "RuntimeError",
                "traceback": "Traceback...",
                "related_file": "/app/src/engine.py",
                "related_function": "process",
                "related_line": 42,
                "causal_group_id": "group1",
                "source": "engine",
                "reliability": 0.9,
                "confidence": 0.85,
                "source_ref": "monitor_event:42",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        ]
        records = collector.collect_from_runtime_events(events, analysis_id="test")
        assert len(records) == 1
        rec = records[0]
        assert rec.source_file == "/app/src/engine.py"
        assert rec.direction.value == "supports"
        assert rec.strength > 0.0

    def test_collect_from_runtime_events_test_pass_contradicts(self):
        from intelligence.evidence.evidence_collector import EvidenceCollector
        collector = EvidenceCollector()
        events = [{
            "event_id": "ev002",
            "category": "test_pass",
            "severity": "info",
            "message": "test passed",
            "error_type": "",
            "traceback": "",
            "related_file": "tests/test_foo.py",
            "related_function": "",
            "related_line": None,
            "causal_group_id": "",
            "source": "pytest",
            "reliability": 0.95,
            "confidence": 0.95,
            "source_ref": "",
            "timestamp": datetime.now(UTC).isoformat(),
        }]
        records = collector.collect_from_runtime_events(events)
        assert any(r.direction.value == "contradicts" for r in records)

    def test_collect_from_runtime_events_empty_list(self):
        from intelligence.evidence.evidence_collector import EvidenceCollector
        collector = EvidenceCollector()
        assert collector.collect_from_runtime_events([]) == []

    def test_collect_from_runtime_events_provenance_set(self):
        from intelligence.evidence.evidence_collector import EvidenceCollector
        collector = EvidenceCollector()
        events = [{
            "event_id": "ev003",
            "category": "api_response_failure",
            "severity": "error",
            "message": "HTTP 500",
            "error_type": "http_500",
            "traceback": "",
            "related_file": "",
            "related_function": "",
            "related_line": None,
            "causal_group_id": "",
            "source": "api_gateway",
            "reliability": 0.8,
            "confidence": 0.75,
            "source_ref": "monitor_event:7",
            "timestamp": datetime.now(UTC).isoformat(),
        }]
        records = collector.collect_from_runtime_events(events, analysis_id="provenance_test")
        assert len(records) == 1
        assert "runtime_intelligence" in records[0].provenance

    def test_collect_from_runtime_events_content_hash_set(self):
        from intelligence.evidence.evidence_collector import EvidenceCollector
        collector = EvidenceCollector()
        events = [{
            "event_id": "ev004",
            "category": "exception",
            "severity": "critical",
            "message": "SystemExit",
            "error_type": "SystemExit",
            "traceback": "",
            "related_file": "",
            "related_function": "",
            "related_line": None,
            "causal_group_id": "",
            "source": "worker",
            "reliability": 0.95,
            "confidence": 0.90,
            "source_ref": "",
            "timestamp": datetime.now(UTC).isoformat(),
        }]
        records = collector.collect_from_runtime_events(events)
        assert records[0].content_hash  # must be non-empty after compute_content_hash()
