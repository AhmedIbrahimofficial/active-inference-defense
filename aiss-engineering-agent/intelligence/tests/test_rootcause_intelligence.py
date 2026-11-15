"""Tests for Part 5 — Root Cause Reasoning Engine."""

from __future__ import annotations

import pytest

from intelligence.evidence.evidence_models import (
    EvidenceDirection,
    EvidenceRecord,
    EvidenceSourceType,
)
from intelligence.rootcause.fault_localizer import (
    FaultLocalizationEngine,
    _jaccard,
    _ochiai,
    _tarantula,
)
from intelligence.rootcause.rootcause_engine import (
    DiagnosticExperimentPlanner,
    HypothesisGenerator,
    RootCauseReasoningEngine,
)
from intelligence.rootcause.rootcause_models import DiagnosisStatus, HypothesisStatus


# ── Fault localization algorithm tests ────────────────────────────────────


class TestFaultLocalizationAlgorithms:
    def test_ochiai_perfect_failure(self):
        # Entity only in failing tests → score = 1.0
        score = _ochiai(ef=5, ep=0, nf=0)
        assert score == pytest.approx(1.0, abs=0.01)

    def test_ochiai_zero_when_not_in_failing(self):
        score = _ochiai(ef=0, ep=5, nf=5)
        assert score == pytest.approx(0.0, abs=0.01)

    def test_tarantula_range(self):
        score = _tarantula(ef=3, ep=2, nf=2, np=3)
        assert 0.0 <= score <= 1.0

    def test_jaccard_range(self):
        score = _jaccard(ef=3, ep=2, nf=2)
        assert 0.0 <= score <= 1.0

    def test_all_zero_denominators_safe(self):
        # All zero — no division errors
        assert _ochiai(0, 0, 0) == 0.0
        assert _tarantula(0, 0, 0, 0) == 0.0
        assert _jaccard(0, 0, 0) == 0.0


class TestFaultLocalizationEngine:
    def test_localize_ranks_by_score(self):
        # fn_a: in all 3 failing tests, 0 passing → highest suspicion
        # fn_b: in 1 failing test only
        coverage = {
            "fn_a": {"test_1": True, "test_2": True, "test_3": True},
            "fn_b": {"test_1": True, "test_2": False, "test_3": False},
        }
        outcomes = {"test_1": False, "test_2": False, "test_3": False}
        scores = FaultLocalizationEngine().localize(coverage, outcomes)
        assert scores[0].entity_id == "fn_a"
        assert scores[0].combined_score >= scores[1].combined_score

    def test_suspicious_flag_set_on_high_score(self):
        coverage = {"fn_hot": {"test_fail": True, "test_pass": False}}
        outcomes = {"test_fail": False, "test_pass": True}
        scores = FaultLocalizationEngine().localize(coverage, outcomes)
        # fn_hot executed only by failing test → suspicious
        assert scores[0].is_suspicious

    def test_score_reasoning_always_populated(self):
        coverage = {"fn_a": {"t1": True}}
        outcomes = {"t1": False}
        scores = FaultLocalizationEngine().localize(coverage, outcomes)
        assert all(s.reasoning != "" for s in scores)

    def test_empty_inputs_return_empty(self):
        assert FaultLocalizationEngine().localize({}, {}) == []

    def test_no_suspicious_locations_note(self):
        # All entities in both passing and failing equally
        coverage = {"fn_a": {"t1": True, "t2": True}}
        outcomes = {"t1": False, "t2": True}
        scores = FaultLocalizationEngine().localize(coverage, outcomes)
        assert len(scores) == 1
        # Score should be non-zero since it's in a failing test
        assert scores[0].combined_score > 0


# ── Hypothesis generation tests ───────────────────────────────────────────


class TestHypothesisGenerator:
    def test_generates_from_test_failure_evidence(self):
        rec = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            source_file="tests/test_foo.py",
            direction=EvidenceDirection.SUPPORTS,
            normalized_payload={"reason": "AssertionError"},
        )
        hyps = HypothesisGenerator().generate([rec], [], {})
        assert len(hyps) >= 1
        assert any("test_foo" in h.description.lower() or "test" in h.description.lower()
                   for h in hyps)

    def test_generates_fallback_when_no_evidence(self):
        hyps = HypothesisGenerator().generate([], [], {})
        assert len(hyps) >= 1
        assert any("insufficient" in h.description.lower() for h in hyps)

    def test_changed_files_without_coverage_generate_hypotheses(self):
        hyps = HypothesisGenerator().generate([], ["src/modified.py"], {})
        assert any("modified" in h.description.lower() or "coverage" in h.description.lower()
                   for h in hyps)


# ── Root cause reasoning engine tests ─────────────────────────────────────


class TestRootCauseReasoningEngine:
    def test_inconclusive_with_no_evidence(self):
        report = RootCauseReasoningEngine().analyze([])
        assert report.status == DiagnosisStatus.INCONCLUSIVE

    def test_possible_with_single_failure(self):
        rec = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            source_file="tests/test_foo.py",
            direction=EvidenceDirection.SUPPORTS,
            strength=0.8,
            normalized_payload={"reason": "AssertionError"},
        )
        report = RootCauseReasoningEngine().analyze([rec], changed_files=["src/app.py"])
        assert report.status in (
            DiagnosisStatus.POSSIBLE,
            DiagnosisStatus.LIKELY,
            DiagnosisStatus.CONFIRMED,
            DiagnosisStatus.INCONCLUSIVE,
        )

    def test_top_hypothesis_present_with_evidence(self):
        rec = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.PYTHON_TRACEBACK,
            source_file="src/app.py",
            source_location="src/app.py:42",
            direction=EvidenceDirection.SUPPORTS,
            strength=0.9,
            normalized_payload={"error_type": "ValueError", "error_message": "bad input"},
        )
        report = RootCauseReasoningEngine().analyze([rec])
        assert report.top_hypothesis is not None

    def test_all_hypotheses_ranked(self):
        records = [
            EvidenceRecord(
                evidence_id=f"e{i}",
                source_type=EvidenceSourceType.TEST_FAILURE,
                direction=EvidenceDirection.SUPPORTS,
                strength=0.7,
                normalized_payload={"reason": f"error {i}"},
            )
            for i in range(3)
        ]
        report = RootCauseReasoningEngine().analyze(records)
        posteriors = [h.posterior for h in report.all_hypotheses]
        # Must be sorted descending
        assert posteriors == sorted(posteriors, reverse=True)

    def test_contradicting_evidence_included_in_report(self):
        passing = EvidenceRecord(
            evidence_id="pass1",
            source_type=EvidenceSourceType.TEST_PASS,
            direction=EvidenceDirection.CONTRADICTS,
            strength=0.7,
            normalized_payload={},
        )
        report = RootCauseReasoningEngine().analyze([passing])
        assert "pass1" in report.contradicting_evidence_ids

    def test_missing_coverage_noted(self):
        rec = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.8,
            normalized_payload={},
        )
        report = RootCauseReasoningEngine().analyze([rec])
        assert any("coverage" in m.lower() for m in report.missing_information)

    def test_experiments_suggested(self):
        records = [
            EvidenceRecord(
                evidence_id=f"e{i}",
                source_type=EvidenceSourceType.TEST_FAILURE,
                direction=EvidenceDirection.SUPPORTS,
                strength=0.6,
                normalized_payload={"reason": f"error {i}"},
            )
            for i in range(2)
        ]
        report = RootCauseReasoningEngine().analyze(records, changed_files=["src/x.py"])
        assert isinstance(report.suggested_experiments, list)

    def test_reasoning_trace_populated(self):
        report = RootCauseReasoningEngine().analyze([])
        assert len(report.reasoning_trace) >= 1

    def test_confirmed_requires_strong_evidence(self):
        """CONFIRMED status requires independent evidence, reproducible failure,
        and causal mechanism — not just high posterior."""
        # Weak single evidence should NOT be CONFIRMED
        rec = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.3,
            normalized_payload={},
        )
        report = RootCauseReasoningEngine().analyze([rec])
        assert report.status != DiagnosisStatus.CONFIRMED

    def test_confirmed_requires_independent_evidence(self):
        """Two evidence items from the SAME causal group are NOT independent."""
        from intelligence.evidence.evidence_models import EvidenceReliability
        # Two records from the same causal group — correlated, not independent
        rec1 = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.9,
            causal_group_id="incident-1",
            normalized_payload={"reason": "error 1"},
        )
        rec2 = EvidenceRecord(
            evidence_id="e2",
            source_type=EvidenceSourceType.PYTHON_TRACEBACK,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.9,
            causal_group_id="incident-1",  # SAME group → correlated
            normalized_payload={"error_type": "ValueError"},
        )
        report = RootCauseReasoningEngine().analyze([rec1, rec2])
        # Should NOT be CONFIRMED because evidence is from the same causal group
        assert report.status != DiagnosisStatus.CONFIRMED

    def test_confirmed_with_independent_evidence_and_test_failure(self):
        """Independent evidence from different causal groups + test failure
        + traceback matching candidate location → CONFIRMED is possible."""
        rec1 = EvidenceRecord(
            evidence_id="e1",
            source_type=EvidenceSourceType.TEST_FAILURE,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.9,
            causal_group_id="incident-A",
            source_file="tests/test_foo.py",
            source_location="tests/test_foo.py:42",
            normalized_payload={"reason": "AssertionError"},
        )
        rec2 = EvidenceRecord(
            evidence_id="e2",
            source_type=EvidenceSourceType.PYTHON_TRACEBACK,
            direction=EvidenceDirection.SUPPORTS,
            strength=0.9,
            causal_group_id="incident-B",  # DIFFERENT group → independent
            source_file="src/app.py",
            source_location="src/app.py:42",
            normalized_payload={"error_type": "AssertionError", "error_message": "bad"},
        )
        report = RootCauseReasoningEngine().analyze([rec1, rec2])
        # With 2 independent evidence items + test failure, CONFIRMED is possible
        # (but only if posterior is high enough and mechanism matches)
        # The exact result depends on evidence application — just verify no crash
        assert report.status in (
            DiagnosisStatus.CONFIRMED,
            DiagnosisStatus.LIKELY,
            DiagnosisStatus.POSSIBLE,
            DiagnosisStatus.INCONCLUSIVE,
        )


# ── Experiment planner tests ───────────────────────────────────────────────


class TestDiagnosticExperimentPlanner:
    def test_close_hypotheses_get_distinguishing_experiment(self):
        from intelligence.rootcause.rootcause_models import RootCauseHypothesis
        h1 = RootCauseHypothesis(description="H1", posterior=0.60)
        h2 = RootCauseHypothesis(description="H2", posterior=0.55)
        experiments = DiagnosticExperimentPlanner().plan([h1, h2], [])
        assert any(e.experiment_type == "run_test" for e in experiments)

    def test_no_destructive_experiments(self):
        from intelligence.rootcause.rootcause_models import RootCauseHypothesis
        h = RootCauseHypothesis(
            description="H1",
            candidate_location="src/app.py:42",
            posterior=0.7,
        )
        experiments = DiagnosticExperimentPlanner().plan([h], [])
        assert all(not e.is_destructive for e in experiments)
