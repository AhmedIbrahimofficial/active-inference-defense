"""Tests for ConfidenceEngine, EvidenceScorer, and InferenceEngine."""

from __future__ import annotations

import math

import pytest

from intelligence.reasoning.confidence_engine import ConfidenceBand, ConfidenceEngine, ScoredResult
from intelligence.reasoning.evidence_scorer import (
    Evidence,
    EvidencePolarity,
    EvidenceScorer,
    EvidenceSource,
)
from intelligence.reasoning.inference_engine import InferenceEngine
from intelligence.reasoning.hypothesis_engine import Hypothesis


# ── EvidenceScorer tests ───────────────────────────────────────────────────

class TestEvidenceScorer:
    def test_strength_is_bounded(self):
        ev = Evidence(
            evidence_id="e1",
            description="test",
            source=EvidenceSource.TEST_FAILURE,
            polarity=EvidencePolarity.SUPPORTING,
            raw_signal=1.0,
            relevance=1.0,
        )
        assert 0.0 <= ev.strength <= 1.0

    def test_strength_zero_for_zero_signal(self):
        ev = Evidence(
            evidence_id="e1", description="x",
            source=EvidenceSource.TEST_FAILURE,
            polarity=EvidencePolarity.SUPPORTING,
            raw_signal=0.0,
        )
        assert ev.strength == 0.0

    def test_neutral_evidence_lr_is_one(self):
        scorer = EvidenceScorer()
        ev = Evidence(
            evidence_id="e1", description="neutral",
            source=EvidenceSource.STATIC_ANALYSIS,
            polarity=EvidencePolarity.NEUTRAL,
            raw_signal=0.8,
        )
        scorer.add(ev)
        assert scorer.likelihood_ratio(ev) == 1.0

    def test_supporting_evidence_lr_greater_than_one(self):
        scorer = EvidenceScorer()
        ev = Evidence(
            evidence_id="e1", description="support",
            source=EvidenceSource.TEST_FAILURE,
            polarity=EvidencePolarity.SUPPORTING,
            raw_signal=0.9,
        )
        scorer.add(ev)
        assert scorer.likelihood_ratio(ev) > 1.0

    def test_contradicting_evidence_lr_less_than_one(self):
        scorer = EvidenceScorer()
        ev = Evidence(
            evidence_id="e1", description="contra",
            source=EvidenceSource.TEST_PASS,
            polarity=EvidencePolarity.CONTRADICTING,
            raw_signal=0.8,
        )
        scorer.add(ev)
        assert scorer.likelihood_ratio(ev) < 1.0

    def test_contradiction_detection(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("s1", "supports", EvidenceSource.TEST_FAILURE,
                            EvidencePolarity.SUPPORTING, 0.9))
        scorer.add(Evidence("c1", "contradicts", EvidenceSource.TEST_PASS,
                            EvidencePolarity.CONTRADICTING, 0.9))
        pairs = scorer.find_contradictions()
        assert len(pairs) >= 1

    def test_aggregate_strength(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("s1", "sup", EvidenceSource.TEST_FAILURE,
                            EvidencePolarity.SUPPORTING, 0.8))
        scorer.add(Evidence("c1", "con", EvidenceSource.TEST_PASS,
                            EvidencePolarity.CONTRADICTING, 0.5))
        stats = scorer.aggregate_strength()
        assert stats["supporting_strength"] > 0
        assert stats["contradicting_strength"] > 0
        assert "net_strength" in stats
        assert stats["evidence_count"] == 2


# ── InferenceEngine tests ──────────────────────────────────────────────────

class TestInferenceEngine:
    def test_bayesian_update_increases_posterior_on_support(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        scorer = EvidenceScorer()
        ev = Evidence("e1", "strong support", EvidenceSource.TEST_FAILURE,
                      EvidencePolarity.SUPPORTING, 0.9)
        scorer.add(ev)

        h = Hypothesis("h1", "some claim", prior=0.5,
                       posterior=0.5, evidence_ids=["e1"])
        result = engine.bayesian_update(h, scorer)

        assert result.posterior > 0.5

    def test_bayesian_update_decreases_posterior_on_contradiction(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        scorer = EvidenceScorer()
        ev = Evidence("e1", "strong contra", EvidenceSource.TEST_PASS,
                      EvidencePolarity.CONTRADICTING, 0.9)
        scorer.add(ev)

        h = Hypothesis("h1", "some claim", prior=0.5,
                       posterior=0.5, evidence_ids=["e1"])
        result = engine.bayesian_update(h, scorer)

        assert result.posterior < 0.5

    def test_bayesian_posterior_clamped(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        scorer = EvidenceScorer()
        for i in range(10):
            scorer.add(Evidence(f"e{i}", "evidence", EvidenceSource.TEST_FAILURE,
                                EvidencePolarity.SUPPORTING, 1.0))

        h = Hypothesis("h1", "claim", prior=0.9,
                       posterior=0.9,
                       evidence_ids=[f"e{i}" for i in range(10)])
        result = engine.bayesian_update(h, scorer)

        assert result.posterior < 1.0
        assert result.posterior > 0.0

    def test_contradiction_penalty_reduces_posterior(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        scorer = EvidenceScorer()
        ev_s = Evidence("s1", "support", EvidenceSource.TEST_FAILURE,
                        EvidencePolarity.SUPPORTING, 0.8)
        scorer.add(ev_s)

        h_no_contra = Hypothesis("h1", "no contra", prior=0.5,
                                  posterior=0.5, evidence_ids=["s1"])
        h_with_contra = Hypothesis("h2", "with contra", prior=0.5,
                                    posterior=0.5, evidence_ids=["s1"],
                                    contradicted_by=["c1"])

        r1 = engine.bayesian_update(h_no_contra, scorer)
        r2 = engine.bayesian_update(h_with_contra, scorer)

        assert r1.posterior > r2.posterior

    def test_uncertainty_estimate_range(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        u = engine.estimate_uncertainty(0.5, 3, False)
        assert 0.0 <= u <= 1.0

    def test_uncertainty_decreases_with_more_evidence(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        u_few = engine.estimate_uncertainty(0.6, 1, False)
        u_many = engine.estimate_uncertainty(0.6, 20, False)
        assert u_many < u_few

    def test_uncertainty_increases_with_contradictions(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        u_no_contra = engine.estimate_uncertainty(0.7, 5, False)
        u_with_contra = engine.estimate_uncertainty(0.7, 5, True)
        assert u_with_contra > u_no_contra

    def test_trace_generated(self, test_cfg):
        engine = InferenceEngine(cfg=test_cfg)
        scorer = EvidenceScorer()
        scorer.add(Evidence("e1", "ev", EvidenceSource.TEST_FAILURE,
                            EvidencePolarity.SUPPORTING, 0.7))
        h = Hypothesis("h1", "claim", prior=0.5, evidence_ids=["e1"])
        result = engine.bayesian_update(h, scorer)
        assert len(result.trace) >= 3


# ── ConfidenceEngine tests ─────────────────────────────────────────────────

class TestConfidenceEngine:
    def _make_result(self, posterior, evidence_count, has_contra=False):
        """Helper: make a mock ReasoningResult."""
        from types import SimpleNamespace
        from intelligence.reasoning.hypothesis_engine import Hypothesis
        h = Hypothesis("h1", "claim", prior=0.5, posterior=posterior)
        return SimpleNamespace(
            hypotheses=[h],
            evidence_count=evidence_count,
            has_contradictions=has_contra,
            uncertainty=0.3,
            supporting_evidence_count=evidence_count,
            contradicting_evidence_count=1 if has_contra else 0,
        )

    def test_insufficient_when_below_min_evidence(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.9, evidence_count=1)  # min=2
        scored = engine.score(result)
        assert scored.band == ConfidenceBand.INSUFFICIENT

    def test_high_confidence_band(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.80, evidence_count=5)
        scored = engine.score(result)
        assert scored.band == ConfidenceBand.HIGH

    def test_medium_confidence_band(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.55, evidence_count=5)
        scored = engine.score(result)
        assert scored.band == ConfidenceBand.MEDIUM

    def test_low_confidence_band(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.20, evidence_count=5)
        scored = engine.score(result)
        assert scored.band == ConfidenceBand.LOW

    def test_insufficient_when_no_hypotheses(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        from types import SimpleNamespace
        result = SimpleNamespace(
            hypotheses=[], evidence_count=10, has_contradictions=False,
            uncertainty=0.5, supporting_evidence_count=10, contradicting_evidence_count=0,
        )
        scored = engine.score(result)
        assert scored.band == ConfidenceBand.INSUFFICIENT

    def test_to_dict_structure(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.80, evidence_count=5)
        scored = engine.score(result)
        d = scored.to_dict()
        assert "confidence" in d
        assert "band" in d
        assert "uncertainty" in d
        assert "notes" in d
        # missing_evidence field intentionally removed — no consumer exists
        assert "missing_evidence" not in d

    def test_notes_populated(self, test_cfg):
        engine = ConfidenceEngine(cfg=test_cfg)
        result = self._make_result(0.80, evidence_count=5)
        scored = engine.score(result)
        assert len(scored.notes) >= 1
