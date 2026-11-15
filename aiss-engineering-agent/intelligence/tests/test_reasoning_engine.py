"""Tests for ReasoningEngine — hypothesis generation and ranking."""

from __future__ import annotations

import pytest

from intelligence.reasoning.reasoning_engine import ReasoningEngine, ReasoningResult
from intelligence.reasoning.hypothesis_engine import HypothesisStatus


@pytest.fixture()
def engine(test_cfg):
    return ReasoningEngine(cfg=test_cfg)


class TestReasoningEngineHypotheses:
    def test_reason_returns_result(self, engine, minimal_context):
        result = engine.reason(context=minimal_context)
        assert isinstance(result, ReasoningResult)

    def test_reason_always_has_hypothesis(self, engine, minimal_context):
        result = engine.reason(context=minimal_context)
        assert len(result.hypotheses) >= 1

    def test_reason_produces_trace(self, engine, minimal_context):
        result = engine.reason(context=minimal_context)
        assert len(result.trace) >= 1
        assert all(isinstance(t, str) for t in result.trace)

    def test_reason_with_runtime_errors_generates_failure_hypothesis(
        self, engine, error_context
    ):
        result = engine.reason(context=error_context)
        hyp_ids = [h.hypothesis_id for h in result.hypotheses]
        assert any("runtime_failure" in hid for hid in hyp_ids)

    def test_reason_with_test_failure_generates_failure_hypothesis(
        self, engine, rich_context
    ):
        result = engine.reason(context=rich_context)
        hyp_ids = [h.hypothesis_id for h in result.hypotheses]
        assert any("runtime_failure" in hid or "untested_change" in hid for hid in hyp_ids)

    def test_reason_modified_files_generates_untested_hypothesis(
        self, engine, rich_context
    ):
        result = engine.reason(context=rich_context)
        hyp_ids = [h.hypothesis_id for h in result.hypotheses]
        assert any("untested" in hid for hid in hyp_ids)

    def test_hypotheses_ranked_by_posterior(self, engine, rich_context):
        result = engine.reason(context=rich_context)
        posteriors = [h.posterior for h in result.hypotheses]
        assert posteriors == sorted(posteriors, reverse=True)

    def test_max_hypotheses_respected(self, test_cfg, rich_context):
        cfg = test_cfg.model_copy(update={"max_hypotheses": 2})
        eng = ReasoningEngine(cfg=cfg)
        result = eng.reason(context=rich_context)
        assert len(result.hypotheses) <= 2

    def test_evidence_count_non_negative(self, engine, minimal_context):
        result = engine.reason(context=minimal_context)
        assert result.evidence_count >= 0

    def test_uncertainty_in_valid_range(self, engine, rich_context):
        result = engine.reason(context=rich_context)
        assert 0.0 <= result.uncertainty <= 1.0

    def test_deterministic_same_input(self, engine, rich_context):
        r1 = engine.reason(context=rich_context)
        r2 = engine.reason(context=rich_context)
        ids1 = [h.hypothesis_id for h in r1.hypotheses]
        ids2 = [h.hypothesis_id for h in r2.hypotheses]
        assert ids1 == ids2
        for h1, h2 in zip(r1.hypotheses, r2.hypotheses):
            assert abs(h1.posterior - h2.posterior) < 1e-9


class TestHypothesisStatuses:
    def test_inconclusive_when_no_evidence(self, test_cfg):
        """Hypothesis without evidence should be INCONCLUSIVE."""
        from intelligence.reasoning.hypothesis_engine import HypothesisEngine
        cfg = test_cfg.model_copy(update={"min_evidence_for_conclusion": 2})
        h_engine = HypothesisEngine()
        h_engine.create("h1", "test hypothesis", prior=0.8)
        # No evidence_ids added
        h_engine.resolve_statuses(
            high_threshold=cfg.high_confidence_threshold,
            low_threshold=cfg.low_confidence_threshold,
            min_evidence=cfg.min_evidence_for_conclusion,
        )
        assert h_engine.get("h1").status == HypothesisStatus.INCONCLUSIVE

    def test_supported_when_high_posterior(self, test_cfg):
        from intelligence.reasoning.hypothesis_engine import HypothesisEngine
        h_engine = HypothesisEngine()
        h = h_engine.create("h1", "supported hypothesis", prior=0.9)
        h.posterior = 0.90
        h.evidence_ids = ["e1", "e2", "e3"]
        h_engine.resolve_statuses(0.75, 0.35, 2)
        assert h.status == HypothesisStatus.SUPPORTED

    def test_refuted_when_low_posterior(self, test_cfg):
        from intelligence.reasoning.hypothesis_engine import HypothesisEngine
        h_engine = HypothesisEngine()
        h = h_engine.create("h1", "refuted hypothesis", prior=0.1)
        h.posterior = 0.10
        h.evidence_ids = ["e1", "e2", "e3"]
        h_engine.resolve_statuses(0.75, 0.35, 2)
        assert h.status == HypothesisStatus.REFUTED
