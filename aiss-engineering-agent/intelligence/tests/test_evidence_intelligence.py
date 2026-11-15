"""Tests for Part 3 — Evidence Intelligence Engine."""

from __future__ import annotations

import pytest

from intelligence.evidence.evidence_collector import EvidenceCollector
from intelligence.evidence.evidence_correlation import (
    EvidenceCorrelationEngine,
    EvidenceQualityChecker,
    EvidenceReliabilityEvaluator,
)
from intelligence.evidence.evidence_models import (
    EvidenceDirection,
    EvidenceRecord,
    EvidenceReliability,
    EvidenceSourceType,
)


# ── Evidence collection tests ──────────────────────────────────────────────


class TestEvidenceCollector:
    def test_python_traceback_extracted(self):
        log = (
            "Traceback (most recent call last):\n"
            '  File "src/app.py", line 42, in handler\n'
            "AssertionError: 0 != 1\n"
        )
        records = EvidenceCollector().collect_from_log_text(log)
        assert len(records) >= 1
        assert records[0].source_type == EvidenceSourceType.PYTHON_TRACEBACK
        assert "AssertionError" in records[0].normalized_payload.get("error_type", "")

    def test_pytest_failure_extracted(self):
        log = "FAILED tests/test_foo.py::test_bar - AssertionError: 0 != 1\n"
        records = EvidenceCollector().collect_from_log_text(log)
        failures = [r for r in records if r.source_type == EvidenceSourceType.TEST_FAILURE]
        assert len(failures) >= 1

    def test_nodejs_error_extracted(self):
        log = (
            "TypeError: Cannot read property 'length' of undefined\n"
            "    at Object.handler (src/routes.js:12:5)\n"
        )
        records = EvidenceCollector().collect_from_log_text(
            log, language="nodejs"
        )
        errors = [r for r in records if r.source_type == EvidenceSourceType.NODEJS_ERROR]
        assert len(errors) >= 1

    def test_test_results_dict_normalized(self):
        results = {
            "test_files": [
                {"file": "tests/test_x.py", "status": "failed", "output_preview": "AssertionError"},
                {"file": "tests/test_y.py", "status": "passed"},
            ]
        }
        records = EvidenceCollector().collect_from_test_results(results)
        failures = [r for r in records if r.source_type == EvidenceSourceType.TEST_FAILURE]
        passes = [r for r in records if r.source_type == EvidenceSourceType.TEST_PASS]
        assert len(failures) == 1
        assert len(passes) == 1

    def test_pass_evidence_has_contradicts_direction(self):
        results = {"test_files": [{"file": "t.py", "status": "passed"}]}
        records = EvidenceCollector().collect_from_test_results(results)
        passes = [r for r in records if r.source_type == EvidenceSourceType.TEST_PASS]
        assert all(r.direction == EvidenceDirection.CONTRADICTS for r in passes)

    def test_git_change_normalized(self):
        records = EvidenceCollector().collect_from_git_change(
            ["src/app.py", "src/models.py"], change_type="modified"
        )
        assert len(records) == 2
        assert all(r.source_type == EvidenceSourceType.GIT_CHANGE for r in records)

    def test_static_analysis_normalized(self):
        findings = [
            {"file": "src/x.py", "line": 10, "type": "undefined_name", "severity": "error"},
        ]
        records = EvidenceCollector().collect_from_static_analysis(findings, tool="ruff")
        assert len(records) == 1
        assert records[0].source_type == EvidenceSourceType.STATIC_ANALYSIS

    def test_raw_reference_never_discarded(self):
        log = "FAILED tests/test_x.py - SomeError\n"
        records = EvidenceCollector().collect_from_log_text(log)
        assert all(r.raw_reference != "" or r.normalized_payload for r in records)

    def test_content_hash_computed(self):
        results = {"test_files": [{"file": "t.py", "status": "failed"}]}
        records = EvidenceCollector().collect_from_test_results(results)
        assert all(r.content_hash != "" for r in records)


# ── Correlation tests ──────────────────────────────────────────────────────


class TestEvidenceCorrelationEngine:
    def _make_record(
        self,
        eid: str,
        source_event_id: str = "",
        causal_group_id: str = "",
        content_hash: str = "",
        observed_at: str = "",
    ) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=eid,
            source_type=EvidenceSourceType.TEST_FAILURE,
            source_event_id=source_event_id,
            causal_group_id=causal_group_id,
            content_hash=content_hash,
            observed_at=observed_at or "2026-01-01T00:00:00+00:00",
        )

    def test_shared_event_id_correlated(self):
        r1 = self._make_record("e1", source_event_id="ev-001")
        r2 = self._make_record("e2", source_event_id="ev-001")
        result = EvidenceCorrelationEngine().correlate([r1, r2])
        assert result["correlation_map"]["e1"].value == "correlated"
        assert result["correlation_map"]["e2"].value == "correlated"

    def test_different_events_independent(self):
        r1 = self._make_record("e1", source_event_id="ev-001")
        r2 = self._make_record("e2", source_event_id="ev-002")
        result = EvidenceCorrelationEngine().correlate([r1, r2])
        assert result["correlation_map"]["e1"].value == "independent"
        assert result["correlation_map"]["e2"].value == "independent"

    def test_duplicate_content_hash_detected(self):
        r1 = self._make_record("e1", content_hash="abc123")
        r2 = self._make_record("e2", content_hash="abc123")
        result = EvidenceCorrelationEngine().correlate([r1, r2])
        duplicates = result["duplicates"]
        assert len(duplicates) >= 1

    def test_causal_group_id_correlated(self):
        r1 = self._make_record("e1", causal_group_id="incident-42")
        r2 = self._make_record("e2", causal_group_id="incident-42")
        r3 = self._make_record("e3", causal_group_id="incident-99")
        result = EvidenceCorrelationEngine().correlate([r1, r2, r3])
        assert result["correlation_map"]["e1"].value == "correlated"
        assert result["correlation_map"]["e3"].value == "independent"

    def test_relationships_recorded(self):
        r1 = self._make_record("e1", source_event_id="ev-001")
        r2 = self._make_record("e2", source_event_id="ev-001")
        result = EvidenceCorrelationEngine().correlate([r1, r2])
        assert len(result["relationships"]) >= 1

    def test_reasoning_recorded(self):
        r1 = self._make_record("e1", source_event_id="ev-001")
        r2 = self._make_record("e2", source_event_id="ev-001")
        result = EvidenceCorrelationEngine().correlate([r1, r2])
        assert any("CORRELATED" in r for r in result["reasoning"])


# ── Reliability evaluation tests ───────────────────────────────────────────


class TestEvidenceReliabilityEvaluator:
    def test_missing_provenance_flag(self):
        rec = EvidenceRecord(
            evidence_id="x",
            source_type=EvidenceSourceType.TEST_FAILURE,
            reliability=EvidenceReliability.HIGH,
            provenance="",
        )
        updated = EvidenceReliabilityEvaluator().evaluate(rec)
        assert "missing_provenance" in updated.quality_flags

    def test_missing_location_flag(self):
        rec = EvidenceRecord(
            evidence_id="x",
            source_type=EvidenceSourceType.TEST_FAILURE,
            source_file="",
            source_location="",
        )
        updated = EvidenceReliabilityEvaluator().evaluate(rec)
        assert "missing_location" in updated.quality_flags


# ── Quality checker tests ──────────────────────────────────────────────────


class TestEvidenceQualityChecker:
    def test_duplicate_hash_counted(self):
        r1 = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            content_hash="same",
        )
        r2 = EvidenceRecord(
            evidence_id="e2",
            source_type=EvidenceSourceType.TEST_FAILURE,
            content_hash="same",
        )
        report = EvidenceQualityChecker().check([r1, r2])
        assert report.duplicate_records >= 1

    def test_contradiction_detected(self):
        r1 = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            source_file="src/app.py",
            direction=EvidenceDirection.SUPPORTS,
            content_hash="a1",
        )
        r2 = EvidenceRecord(
            evidence_id="e2",
            source_type=EvidenceSourceType.TEST_PASS,
            source_file="src/app.py",
            direction=EvidenceDirection.CONTRADICTS,
            content_hash="b2",
        )
        report = EvidenceQualityChecker().check([r1, r2])
        contradiction_conflicts = [
            c for c in report.conflicts if c.conflict_type == "contradiction"
        ]
        assert len(contradiction_conflicts) >= 1

    def test_quality_score_reduced_by_duplicates(self):
        records = [
            EvidenceRecord(
                evidence_id=f"e{i}",
                source_type=EvidenceSourceType.TEST_FAILURE,
                content_hash="same_hash",
            )
            for i in range(5)
        ]
        report = EvidenceQualityChecker().check(records)
        assert report.quality_score < 1.0

    def test_clean_records_full_quality(self):
        records = [
            EvidenceRecord(
                evidence_id=f"e{i}",
                source_type=EvidenceSourceType.TEST_FAILURE,
                content_hash=f"hash{i}",
                provenance="collector",
                source_file="test.py",
            )
            for i in range(3)
        ]
        report = EvidenceQualityChecker().check(records)
        assert report.quality_score > 0.5
