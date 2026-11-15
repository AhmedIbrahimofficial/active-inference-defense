"""STAGE 4 tests — BUG-4: Correlation-aware Bayesian reasoning.

Mathematical experiments (A-H) as specified:
A. One event → several observations
B. Multiple observations from same incident
C. Independent observations from separate incidents
D. Supporting + contradicting in one causal group
E. Duplicate observations
F. Missing causal_group_id
G. Very large likelihood ratios
H. Extremely small likelihood ratios

All numeric results verified against hand-computed expected values.
"""

from __future__ import annotations

import math
import uuid

import pytest

from intelligence.config.intelligence_config import IntelligenceConfig
from intelligence.reasoning.evidence_aggregator import EvidenceAggregator
from intelligence.reasoning.evidence_scorer import (
    Evidence,
    EvidencePolarity,
    EvidenceScorer,
    EvidenceSource,
)
from intelligence.reasoning.inference_engine import InferenceEngine
from intelligence.reasoning.hypothesis_engine import Hypothesis


# ── Helpers ────────────────────────────────────────────────────────────────

def _cfg(discount: float = 0.3) -> IntelligenceConfig:
    import tempfile
    from pathlib import Path
    tmp = Path(tempfile.mkdtemp()) / "agg_test.db"
    return IntelligenceConfig(db_path=tmp, correlation_discount=discount)


def _sup(eid: str, signal: float, group: str = "", source: EvidenceSource = EvidenceSource.TEST_FAILURE) -> Evidence:
    return Evidence(eid, f"ev_{eid}", source=source,
                    polarity=EvidencePolarity.SUPPORTING,
                    raw_signal=signal, causal_group_id=group)


def _con(eid: str, signal: float, group: str = "") -> Evidence:
    return Evidence(eid, f"ev_{eid}", source=EvidenceSource.TEST_PASS,
                    polarity=EvidencePolarity.CONTRADICTING,
                    raw_signal=signal, causal_group_id=group)


# ── EvidenceAggregator unit tests ──────────────────────────────────────────


class TestEvidenceAggregatorA:
    """A. One event producing several observations — same causal_group_id."""

    def test_single_group_posterior_below_independent(self):
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # Three observations from the same incident
        for i in range(3):
            scorer.add(_sup(f"e{i}", 0.9, group="incident-0"))

        result = agg.aggregate("H:test", ["e0", "e1", "e2"], prior=0.6, scorer=scorer)

        # With d=1.0 (full independence) we'd get very high posterior
        cfg_indep = _cfg(discount=1.0)
        agg_indep = EvidenceAggregator(cfg=cfg_indep)
        scorer2 = EvidenceScorer()
        for i in range(3):
            scorer2.add(_sup(f"e{i}", 0.9, group="incident-0"))
        result_indep = agg_indep.aggregate("H:test", ["e0", "e1", "e2"], prior=0.6, scorer=scorer2)

        assert result.posterior < result_indep.posterior, (
            f"Correlated posterior {result.posterior:.4f} must be < "
            f"independent {result_indep.posterior:.4f}"
        )

    def test_single_group_has_one_group(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        for i in range(3):
            scorer.add(_sup(f"e{i}", 0.9, group="same-group"))
        result = agg.aggregate("H:t", ["e0", "e1", "e2"], prior=0.5, scorer=scorer)
        assert len(result.groups) == 1

    def test_single_group_method_correlated_discount(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        for i in range(3):
            scorer.add(_sup(f"e{i}", 0.9, group="same-group"))
        result = agg.aggregate("H:t", ["e0", "e1", "e2"], prior=0.5, scorer=scorer)
        assert result.groups[0].method == "correlated_discount"
        assert result.groups[0].discount_applied == pytest.approx(0.3)


class TestEvidenceAggregatorB:
    """B. Multiple observations from same incident — posterior bounded."""

    def test_ten_correlated_items_posterior_below_threshold(self):
        """10 correlated strong items must not produce confidence ≈ 1.0."""
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        for i in range(10):
            scorer.add(_sup(f"e{i}", 0.9, group="big-incident"))
        ev_ids = [f"e{i}" for i in range(10)]
        result = agg.aggregate("H:t", ev_ids, prior=0.6, scorer=scorer)
        # Should NOT saturate to 1.0
        assert result.posterior < 0.999, (
            f"10 correlated items should not saturate to 1.0 (got {result.posterior:.6f})"
        )

    def test_independent_posterior_would_saturate(self):
        """Verify the PROBLEM exists with d=1.0 to confirm the fix is necessary."""
        cfg = _cfg(discount=1.0)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        for i in range(10):
            scorer.add(_sup(f"e{i}", 0.9, group="big-incident"))
        ev_ids = [f"e{i}" for i in range(10)]
        result = agg.aggregate("H:t", ev_ids, prior=0.6, scorer=scorer)
        # With d=1.0 all 10 treated as independent → very high (demonstrates the bug)
        assert result.posterior > 0.999


class TestEvidenceAggregatorC:
    """C. Independent observations from separate incidents."""

    def test_three_independent_groups_accumulate_evidence(self):
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="incident-A"))
        scorer.add(_sup("e1", 0.7, group="incident-B"))
        scorer.add(_sup("e2", 0.6, group="incident-C"))
        result = agg.aggregate("H:t", ["e0", "e1", "e2"], prior=0.4, scorer=scorer)

        # Three independent groups → each contributes fully → higher posterior than single
        single_scorer = EvidenceScorer()
        single_scorer.add(_sup("e0", 0.8, group="incident-A"))
        result_single = agg.aggregate("H:t", ["e0"], prior=0.4, scorer=single_scorer)

        assert result.posterior > result_single.posterior

    def test_three_independent_groups_creates_three_group_objects(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="A"))
        scorer.add(_sup("e1", 0.7, group="B"))
        scorer.add(_sup("e2", 0.6, group="C"))
        result = agg.aggregate("H:t", ["e0", "e1", "e2"], prior=0.4, scorer=scorer)
        assert len(result.groups) == 3

    def test_each_independent_group_uses_single_method(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="A"))
        scorer.add(_sup("e1", 0.7, group="B"))
        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.5, scorer=scorer)
        for g in result.groups:
            assert g.method == "single"


class TestEvidenceAggregatorD:
    """D. Supporting + contradicting in one causal group."""

    def test_mixed_polarity_group_partial_cancellation(self):
        """Supporting + contradicting in same group: logLR should partially cancel."""
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # Strong supporting
        scorer.add(_sup("s1", 0.9, group="incident-0"))
        # Moderate contradicting — opposite sign logLR
        scorer.add(_con("c1", 0.6, group="incident-0"))

        result = agg.aggregate("H:t", ["s1", "c1"], prior=0.5, scorer=scorer)

        # Also run with only supporting
        scorer2 = EvidenceScorer()
        scorer2.add(_sup("s1", 0.9, group="incident-0"))
        result_sup_only = agg.aggregate("H:t", ["s1"], prior=0.5, scorer=scorer2)

        # Mixed should yield lower posterior than supporting-only
        assert result.posterior < result_sup_only.posterior

    def test_equal_opposing_logLR_near_neutral(self):
        """Exactly balanced support and contradiction → posterior ≈ prior."""
        cfg = _cfg(discount=1.0)  # d=1 to isolate cancellation
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # Same source strength — LRs should cancel
        ev_s = Evidence("s1", "sup", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.SUPPORTING, raw_signal=0.5,
                        causal_group_id="g1")
        ev_c = Evidence("c1", "con", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.CONTRADICTING, raw_signal=0.5,
                        causal_group_id="g1")
        scorer.add(ev_s)
        scorer.add(ev_c)

        result = agg.aggregate("H:t", ["s1", "c1"], prior=0.5, scorer=scorer)

        # logLR_s = +log(LR_s), logLR_c = -log(LR_s) → sum ≈ 0 → LR ≈ 1 → posterior ≈ prior
        # With d=1: group_logLR = strongest + 1.0 * remaining
        # strongest = log(LR_s), remaining = -log(LR_s) → sum = 0
        assert abs(result.posterior - 0.5) < 0.05


class TestEvidenceAggregatorE:
    """E. Duplicate observations (same evidence registered twice with different IDs)."""

    def test_two_identical_observations_same_group_discounted(self):
        """Two items with same signal in same group treated as correlated."""
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="dup-group"))
        scorer.add(_sup("e1", 0.8, group="dup-group"))  # Same data, different ID

        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.5, scorer=scorer)

        # Only 1 group, discount applied
        assert len(result.groups) == 1
        assert result.groups[0].method == "correlated_discount"


class TestEvidenceAggregatorF:
    """F. Missing causal_group_id → each item treated as own group."""

    def test_no_group_id_each_item_independent(self):
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # No causal_group_id set — each item is its own group
        scorer.add(Evidence("e0", "ev0", source=EvidenceSource.TEST_FAILURE,
                            polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8))
        scorer.add(Evidence("e1", "ev1", source=EvidenceSource.RUNTIME_ERROR,
                            polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7))
        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.4, scorer=scorer)

        # Two separate groups (each item is own group)
        assert len(result.groups) == 2
        for g in result.groups:
            assert g.method == "single"

    def test_missing_group_id_posterior_matches_naive_bayes(self):
        """With no group IDs, aggregation = naive Bayes product (all independent)."""
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        ev_a = Evidence("e0", "ev0", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8)
        ev_b = Evidence("e1", "ev1", source=EvidenceSource.RUNTIME_ERROR,
                        polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7)
        scorer.add(ev_a)
        scorer.add(ev_b)
        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.5, scorer=scorer)

        # Hand compute: prior_odds=1, * LR_a * LR_b
        lr_a = ev_a.likelihood_ratio
        lr_b = ev_b.likelihood_ratio
        expected_odds = 1.0 * lr_a * lr_b
        expected_post = expected_odds / (1 + expected_odds)

        assert abs(result.posterior - expected_post) < 1e-6


class TestEvidenceAggregatorG:
    """G. Very large likelihood ratios — numerical stability."""

    def test_very_high_signal_clamped(self):
        """signal=1.0 produces LR at max — should not overflow."""
        cfg = _cfg(discount=0.3)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        for i in range(5):
            scorer.add(_sup(f"e{i}", 1.0, group=f"g{i}"))  # independent max-signal items
        result = agg.aggregate("H:t", [f"e{i}" for i in range(5)], prior=0.5, scorer=scorer)
        # Must not overflow or return NaN
        assert math.isfinite(result.posterior)
        assert 0.0 < result.posterior < 1.0

    def test_effective_lr_clamped(self):
        cfg = _cfg(discount=1.0)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # 20 max-signal items would make LR^20 → ∞ without clamping
        for i in range(20):
            scorer.add(_sup(f"e{i}", 1.0, group=f"g{i}"))
        result = agg.aggregate("H:t", [f"e{i}" for i in range(20)], prior=0.5, scorer=scorer)
        assert math.isfinite(result.effective_lr)
        assert result.posterior < 1.0


class TestEvidenceAggregatorH:
    """H. Extremely small likelihood ratios — numerical stability."""

    def test_very_low_signal_near_neutral(self):
        """Extremely weak evidence should barely move the posterior."""
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.001, group=""))
        result = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer)
        assert math.isfinite(result.posterior)
        assert abs(result.posterior - 0.5) < 0.05  # barely moved from prior

    def test_very_strong_contradicting_lowers_posterior(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_con("c0", 0.99, group=""))
        result = agg.aggregate("H:t", ["c0"], prior=0.5, scorer=scorer)
        assert result.posterior < 0.25  # substantially below 0.5
        assert math.isfinite(result.posterior)


# ── Mathematical validation ────────────────────────────────────────────────


class TestMathematicalValidation:
    """STAGE 9: Verify results against hand-computed expected values."""

    def test_prior_to_prior_odds(self):
        """P(H) = 0.6 → prior_odds = 1.5."""
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        # No evidence → posterior = prior
        result = agg.aggregate("H:t", [], prior=0.6, scorer=scorer)
        assert result.posterior == pytest.approx(0.6, abs=1e-5)

    def test_neutral_evidence_no_change(self):
        """LR=1.0 must not change posterior."""
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        neutral = Evidence("n1", "neutral", source=EvidenceSource.STATIC_ANALYSIS,
                           polarity=EvidencePolarity.NEUTRAL, raw_signal=0.8)
        scorer.add(neutral)
        result = agg.aggregate("H:t", ["n1"], prior=0.5, scorer=scorer)
        # Neutral evidence: LR=1 → no change
        assert abs(result.posterior - 0.5) < 1e-6

    def test_single_independent_item_matches_naive_bayes(self):
        """One item, no group → result = classical Bayesian update."""
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        ev = _sup("e0", 0.7, group="")
        scorer.add(ev)
        result = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer)

        lr = ev.likelihood_ratio
        prior_odds = 0.5 / 0.5
        post_odds = prior_odds * lr
        expected = post_odds / (1 + post_odds)

        assert abs(result.posterior - expected) < 1e-9

    def test_two_independent_matches_naive_bayes_product(self):
        """Two items with different group IDs → classical Naive Bayes."""
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        ev_a = _sup("e0", 0.8, group="A")
        ev_b = _sup("e1", 0.6, group="B")
        scorer.add(ev_a)
        scorer.add(ev_b)
        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.5, scorer=scorer)

        lr_a = ev_a.likelihood_ratio
        lr_b = ev_b.likelihood_ratio
        prior_odds = 0.5 / 0.5
        post_odds = prior_odds * lr_a * lr_b
        expected = post_odds / (1 + post_odds)

        assert abs(result.posterior - expected) < 1e-9

    def test_correlated_group_discount_formula(self):
        """Verify group_logLR = logLR_strongest + d * sum(remaining)."""
        d = 0.3
        cfg = _cfg(discount=d)
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        ev_a = _sup("e0", 0.9, group="g1")   # strongest
        ev_b = _sup("e1", 0.7, group="g1")   # remaining
        scorer.add(ev_a)
        scorer.add(ev_b)
        result = agg.aggregate("H:t", ["e0", "e1"], prior=0.5, scorer=scorer)

        lr_a = ev_a.likelihood_ratio
        lr_b = ev_b.likelihood_ratio
        log_lr_a = math.log(max(lr_a, 1e-9))
        log_lr_b = math.log(max(lr_b, 1e-9))

        # Strongest is e0 (larger |logLR|), remaining is e1
        expected_group_logLR = log_lr_a + d * log_lr_b
        expected_post_odds = (0.5 / 0.5) * math.exp(expected_group_logLR)
        expected_post = expected_post_odds / (1 + expected_post_odds)

        assert abs(result.posterior - expected_post) < 1e-9

    def test_contradiction_penalty_applied_after_aggregation(self):
        """Contradiction penalty multiplies posterior by (1 - penalty)."""
        penalty = 0.4
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="g1"))

        result_no_penalty = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer,
                                           contradiction_penalty=0.0)
        result_with_penalty = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer,
                                             contradiction_penalty=penalty)

        expected = result_no_penalty.posterior * (1 - penalty)
        # Clamp applied after → check within clamp range
        expected_clamped = max(1e-6, min(1.0 - 1e-6, expected))
        assert abs(result_with_penalty.posterior - expected_clamped) < 1e-9

    def test_supporting_evidence_increases_posterior(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_sup("e0", 0.8, group="g1"))
        result = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer)
        assert result.posterior > 0.5

    def test_contradicting_evidence_decreases_posterior(self):
        cfg = _cfg()
        agg = EvidenceAggregator(cfg=cfg)
        scorer = EvidenceScorer()
        scorer.add(_con("c0", 0.8, group="g1"))
        result = agg.aggregate("H:t", ["c0"], prior=0.5, scorer=scorer)
        assert result.posterior < 0.5

    def test_insufficient_evidence_inconclusive(self, test_cfg):
        """Single evidence item with min_evidence=2 → INCONCLUSIVE band."""
        from intelligence.reasoning.confidence_engine import ConfidenceBand, ConfidenceEngine
        from types import SimpleNamespace
        from intelligence.reasoning.hypothesis_engine import Hypothesis

        h = Hypothesis("h1", "claim", prior=0.5, posterior=0.8)
        mock_result = SimpleNamespace(
            hypotheses=[h],
            evidence_count=1,   # below min=2
            has_contradictions=False,
            uncertainty=0.3,
            supporting_evidence_count=1,
            contradicting_evidence_count=0,
        )
        eng = ConfidenceEngine(cfg=test_cfg)
        scored = eng.score(mock_result)
        assert scored.band == ConfidenceBand.INSUFFICIENT

    def test_full_pipeline_confidence_not_saturated(self, test_cfg):
        """With 3 correlated events, confidence must NOT be 1.000."""
        import uuid
        from intelligence.context.context_models import (
            EngineeringContext, FileContext, ProjectMetadata,
            RuntimeEventContext, ContextSource,
        )
        from intelligence.core.intelligence_core import IntelligenceCore

        ctx = EngineeringContext(
            context_id=str(uuid.uuid4()),
            project=ProjectMetadata(project_name="test"),
            files=[FileContext(path="/src/app.ts", relative_path="src/app.ts",
                               language="typescript", source=ContextSource.CALLER_PROVIDED)],
            runtime_events=[
                RuntimeEventContext(
                    event_type="test_failure", message=f"Failure {i}",
                    severity="error", source=ContextSource.CALLER_PROVIDED,
                )
                for i in range(3)
            ],
        )
        core = IntelligenceCore(cfg=test_cfg)
        core.initialize()
        result = core.analyze(ctx.model_dump())
        core.shutdown()

        assert result["confidence"] < 0.999, (
            f"BUG-4 regression: confidence={result['confidence']:.6f} saturated to ≈1.0. "
            "Correlated evidence must be discounted."
        )
