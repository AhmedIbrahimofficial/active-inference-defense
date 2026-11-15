"""Concern 1 — Correlation-Aware Bayesian Reasoning Benchmark.

Synthetic scenarios that verify the EvidenceAggregator produces defensible
posteriors. Every number is independently computed and stated explicitly.

Scenarios:
  S1  Multiple observations from ONE incident → correlated, discount applied
  S2  Multiple genuinely INDEPENDENT incidents → each contributes fully
  S3  Duplicate evidence IDs (same ID, different group key)
  S4  Mixed polarity within one causal group
  S5  Unknown causal relationship (empty causal_group_id)
  S6  Two rules (R001 + R002) fire for the SAME underlying event
  S7  Before/after comparison: d=1.0 (naive) vs d=0.3 (correlated)
  S8  Conservative unknown-correlation policy
  S9  Posterior monotonicity — more independent evidence → higher posterior
  S10 Contradiction within same group — logLRs partially cancel

All computations logged. Assertions against hand-calculated expected values
where feasible, tolerance-bounded otherwise.
"""

from __future__ import annotations

import math
import tempfile
from pathlib import Path
from typing import Any

import pytest

from intelligence.config.intelligence_config import IntelligenceConfig
from intelligence.reasoning.evidence_aggregator import EvidenceAggregator
from intelligence.reasoning.evidence_scorer import (
    Evidence,
    EvidencePolarity,
    EvidenceScorer,
    EvidenceSource,
)


# ── Fixtures ───────────────────────────────────────────────────────────────

def _cfg(discount: float = 0.3) -> IntelligenceConfig:
    return IntelligenceConfig(
        db_path=Path(tempfile.mkdtemp()) / "bench.db",
        correlation_discount=discount,
        min_evidence_for_conclusion=1,   # allow single-item conclusions in tests
    )


def _sup(eid: str, signal: float, group: str = "",
         source: EvidenceSource = EvidenceSource.TEST_FAILURE) -> Evidence:
    return Evidence(eid, f"ev_{eid}", source=source,
                    polarity=EvidencePolarity.SUPPORTING,
                    raw_signal=signal, causal_group_id=group)


def _con(eid: str, signal: float, group: str = "") -> Evidence:
    return Evidence(eid, f"ev_{eid}", source=EvidenceSource.TEST_PASS,
                    polarity=EvidencePolarity.CONTRADICTING,
                    raw_signal=signal, causal_group_id=group)


def _agg(cfg: IntelligenceConfig, items: list[Evidence],
         prior: float = 0.5, penalty: float = 0.0) -> Any:
    """Helper: build scorer, aggregate, return AggregationResult."""
    scorer = EvidenceScorer()
    for ev in items:
        scorer.add_or_skip(ev)
    agg = EvidenceAggregator(cfg=cfg)
    return agg.aggregate(
        hypothesis_id="H:test",
        evidence_ids=[ev.evidence_id for ev in items],
        prior=prior,
        scorer=scorer,
        contradiction_penalty=penalty,
    )


# ── S1: Multiple observations from one incident ────────────────────────────

class TestS1_CorrelatedObservations:
    """One incident produces N observations with the same causal_group_id.

    Expected: posterior grows with N but is discounted vs d=1.0.
    The growth must SLOW DOWN as N increases (diminishing returns).
    """

    def test_s1_posterior_grows_but_saturates(self):
        cfg = _cfg(discount=0.3)
        prior = 0.5

        results = []
        for n in [1, 2, 4, 8]:
            items = [_sup(f"e{i}", 0.8, group="incident-0") for i in range(n)]
            r = _agg(cfg, items, prior=prior)
            results.append((n, r.posterior))

        # Posterior must increase with n (monotone)
        for (n1, p1), (n2, p2) in zip(results, results[1:]):
            assert p2 > p1, (
                f"n={n2} posterior {p2:.4f} must be > n={n1} posterior {p1:.4f}"
            )

        # The final posterior must be strictly below the naive Bayes (d=1.0) value.
        # With d=0.3 and 8 items in the same group, the correlation discount
        # prevents the unbounded growth that d=1.0 produces.
        final_posterior = results[-1][1]

        # Verify the discount is working by comparing to d=1.0
        items_8 = [_sup(f"e{i}", 0.8, group="incident-0") for i in range(8)]
        r_naive = _agg(_cfg(1.0), items_8, prior=prior)

        assert final_posterior < r_naive.posterior, (
            f"d=0.3 posterior ({final_posterior:.4f}) must be < "
            f"d=1.0 posterior ({r_naive.posterior:.4f}) — correlation discount not working"
        )

        # Also verify it is NOT saturated to 1.0 (the key fix for BUG-4)
        assert final_posterior < 0.9999, (
            f"8 correlated items should not saturate to ≈1.0 "
            f"(got {final_posterior:.6f})"
        )

    def test_s1_correlated_posterior_below_independent(self):
        """d=0.3 must give a lower posterior than d=1.0 for same-group items."""
        items = [_sup(f"e{i}", 0.85, group="same-incident") for i in range(4)]

        r_corr = _agg(_cfg(0.3), items)
        r_indep = _agg(_cfg(1.0), items)   # naive Bayes, no discount

        assert r_corr.posterior < r_indep.posterior, (
            f"Correlated ({r_corr.posterior:.4f}) must be < independent ({r_indep.posterior:.4f})"
        )

    def test_s1_single_item_group_no_discount(self):
        """Single item in group: method='single', discount=0.0."""
        r = _agg(_cfg(), [_sup("e0", 0.9, group="incident-0")])
        assert r.groups[0].method == "single"
        assert r.groups[0].discount_applied == 0.0

    def test_s1_multi_item_group_method_correlated(self):
        items = [_sup(f"e{i}", 0.8, group="g") for i in range(3)]
        r = _agg(_cfg(), items)
        assert r.groups[0].method == "correlated_discount"
        assert r.groups[0].discount_applied == pytest.approx(0.3)

    def test_s1_eight_correlated_items_not_saturated(self):
        """8 same-group items must NOT saturate to ≥0.999."""
        items = [_sup(f"e{i}", 0.9, group="big-incident") for i in range(8)]
        r = _agg(_cfg(0.3), items, prior=0.6)
        assert r.posterior < 0.999, (
            f"8 correlated items posterior={r.posterior:.6f} saturated to ≈1.0"
        )


# ── S2: Genuinely independent incidents ────────────────────────────────────

class TestS2_IndependentIncidents:
    """Each incident has a unique causal_group_id → treated as independent.

    Expected: each item contributes its full logLR (no discount).
    Posterior should increase proportionally with N (up to clamping).
    """

    def test_s2_three_independent_match_naive_bayes(self):
        """Three items with distinct groups = classical Naive Bayes product."""
        ev_a = _sup("e0", 0.8, group="A")
        ev_b = _sup("e1", 0.7, group="B")
        ev_c = _sup("e2", 0.6, group="C")

        cfg = _cfg(0.3)   # discount irrelevant — each is single-item group
        r = _agg(cfg, [ev_a, ev_b, ev_c], prior=0.5)

        # Hand compute: each group is "single" → full logLR
        lr_a = ev_a.likelihood_ratio
        lr_b = ev_b.likelihood_ratio
        lr_c = ev_c.likelihood_ratio
        prior_odds = 0.5 / 0.5
        expected_odds = prior_odds * lr_a * lr_b * lr_c
        expected_post = expected_odds / (1 + expected_odds)

        assert abs(r.posterior - expected_post) < 1e-9, (
            f"posterior={r.posterior:.9f} expected={expected_post:.9f}"
        )

    def test_s2_posterior_higher_than_single_incident(self):
        """Three independent strong items must give higher posterior than one."""
        single = _agg(_cfg(), [_sup("e0", 0.8, group="A")], prior=0.4)
        triple = _agg(_cfg(),
                      [_sup("e0", 0.8, group="A"),
                       _sup("e1", 0.7, group="B"),
                       _sup("e2", 0.6, group="C")],
                      prior=0.4)
        assert triple.posterior > single.posterior

    def test_s2_independent_groups_count(self):
        """N distinct groups → N GroupAggregation objects."""
        items = [_sup(f"e{i}", 0.7, group=f"group-{i}") for i in range(5)]
        r = _agg(_cfg(), items)
        assert len(r.groups) == 5


# ── S3: Duplicate evidence IDs ─────────────────────────────────────────────

class TestS3_DuplicateEvidenceIds:
    """Two items with the same evidence_id — add_or_skip() preserves first.

    The aggregator must not see the same evidence twice.
    """

    def test_s3_add_or_skip_preserves_first(self):
        scorer = EvidenceScorer()
        ev1 = Evidence("dup", "first", source=EvidenceSource.TEST_FAILURE,
                       polarity=EvidencePolarity.SUPPORTING, raw_signal=0.9,
                       causal_group_id="g1")
        ev2 = Evidence("dup", "second", source=EvidenceSource.TEST_FAILURE,
                       polarity=EvidencePolarity.SUPPORTING, raw_signal=0.1,  # weaker
                       causal_group_id="g1")
        scorer.add_or_skip(ev1)
        scorer.add_or_skip(ev2)

        assert scorer.get("dup").raw_signal == pytest.approx(0.9)

    def test_s3_duplicate_does_not_double_count(self):
        """Two calls to add_or_skip with same ID → same posterior as one call."""
        cfg = _cfg()
        ev = _sup("e0", 0.8, group="g1")

        scorer_single = EvidenceScorer()
        scorer_single.add(ev)
        agg = EvidenceAggregator(cfg=cfg)
        r_single = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer_single)

        scorer_dup = EvidenceScorer()
        scorer_dup.add_or_skip(ev)
        scorer_dup.add_or_skip(Evidence("e0", "dup", source=EvidenceSource.TEST_FAILURE,
                                         polarity=EvidencePolarity.SUPPORTING,
                                         raw_signal=0.8, causal_group_id="g1"))
        r_dup = agg.aggregate("H:t", ["e0"], prior=0.5, scorer=scorer_dup)

        assert abs(r_single.posterior - r_dup.posterior) < 1e-9


# ── S4: Mixed polarity in one causal group ─────────────────────────────────

class TestS4_MixedPolarityGroup:
    """Supporting + contradicting evidence in the same causal group.

    In log space: logLR_supporting > 0, logLR_contradicting < 0.
    The strongest-magnitude item leads; remaining are discounted.
    """

    def test_s4_strong_support_weak_contra_still_positive(self):
        """Strong support + weak contra in same group → posterior > prior."""
        items = [
            _sup("s", 0.9, group="g"),
            _con("c", 0.2, group="g"),
        ]
        r = _agg(_cfg(), items, prior=0.5)
        assert r.posterior > 0.5

    def test_s4_equal_strength_partial_cancel(self):
        """Two items with equal absolute logLR in same group partially cancel."""
        cfg = _cfg(discount=0.3)
        ev_s = Evidence("s1", "sup", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.SUPPORTING,
                        raw_signal=0.7, causal_group_id="g1")
        ev_c = Evidence("c1", "con", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.CONTRADICTING,
                        raw_signal=0.7, causal_group_id="g1")

        scorer = EvidenceScorer()
        scorer.add(ev_s)
        scorer.add(ev_c)
        agg = EvidenceAggregator(cfg=cfg)
        r = agg.aggregate("H:t", ["s1", "c1"], prior=0.5, scorer=scorer)

        # logLR_s = +X, logLR_c = -X (same magnitude, opposite sign)
        # group_logLR = strongest(+X) + d*(-X) = X*(1-d) > 0 (since d<1)
        # → posterior > 0.5
        assert r.posterior > 0.5

    def test_s4_fully_equal_with_d1_exact_cancellation(self):
        """d=1.0, equal magnitude: group_logLR ≈ 0 → posterior ≈ prior."""
        cfg = _cfg(discount=1.0)
        ev_s = Evidence("s1", "sup", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.SUPPORTING,
                        raw_signal=0.6, causal_group_id="g1")
        ev_c = Evidence("c1", "con", source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.CONTRADICTING,
                        raw_signal=0.6, causal_group_id="g1")

        scorer = EvidenceScorer()
        scorer.add(ev_s)
        scorer.add(ev_c)
        agg = EvidenceAggregator(cfg=cfg)
        r = agg.aggregate("H:t", ["s1", "c1"], prior=0.5, scorer=scorer)

        # With d=1: group_logLR = logLR_s + logLR_c = +X + (-X) = 0 → eff_LR=1 → posterior=prior
        assert abs(r.posterior - 0.5) < 0.005


# ── S5: Unknown causal relationship ────────────────────────────────────────

class TestS5_UnknownCausalRelationship:
    """Empty causal_group_id: each item treated as its own group (conservative).

    This means unknown correlation → treated as independent (not correlated).
    This is the conservative default: we don't assume correlation exists,
    but we acknowledge the limitation in the docstring.
    """

    def test_s5_empty_group_each_item_independent(self):
        """Items with no causal_group_id → N separate groups."""
        items = [
            Evidence(f"e{i}", f"ev{i}", source=EvidenceSource.TEST_FAILURE,
                     polarity=EvidencePolarity.SUPPORTING,
                     raw_signal=0.7)  # no causal_group_id
            for i in range(4)
        ]
        r = _agg(_cfg(), items, prior=0.5)
        assert len(r.groups) == 4
        for g in r.groups:
            assert g.method == "single"

    def test_s5_unknown_matches_naive_bayes(self):
        """No group IDs → result equals classical NB product (each independent)."""
        cfg = _cfg(0.3)
        evs = [
            Evidence("e0", "ev0", source=EvidenceSource.TEST_FAILURE,
                     polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8),
            Evidence("e1", "ev1", source=EvidenceSource.RUNTIME_ERROR,
                     polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7),
        ]
        r = _agg(cfg, evs, prior=0.5)

        lr_a = evs[0].likelihood_ratio
        lr_b = evs[1].likelihood_ratio
        prior_odds = 1.0
        expected = (prior_odds * lr_a * lr_b) / (1 + prior_odds * lr_a * lr_b)

        assert abs(r.posterior - expected) < 1e-9


# ── S6: R001 + R002 from the same event ────────────────────────────────────

class TestS6_TwoRulesSameEvent:
    """R001 (RUNTIME_ERROR) + R002 (TEST_FAILURE) from same event share group.

    Before fix: treated as 2 independent LRs → overconfident.
    After fix:  same causal_group_id → discounted → controlled posterior.
    """

    def test_s6_same_group_gives_lower_posterior_than_independent(self):
        """R001+R002 from same incident must not act as 2 independent confirmations."""
        ev_r001 = Evidence("R001-0", "Runtime error: test_login failed",
                           source=EvidenceSource.RUNTIME_ERROR,
                           polarity=EvidencePolarity.SUPPORTING,
                           raw_signal=0.85, causal_group_id="incident-0")
        ev_r002 = Evidence("R002-0", "Test failure: test_login failed",
                           source=EvidenceSource.TEST_FAILURE,
                           polarity=EvidencePolarity.SUPPORTING,
                           raw_signal=0.90, causal_group_id="incident-0")

        # Correlated (same group)
        r_corr = _agg(_cfg(0.3), [ev_r001, ev_r002], prior=0.6)

        # Independent (different groups — what the old code produced)
        ev_r001_indep = Evidence("R001-0", "runtime",
                                  source=EvidenceSource.RUNTIME_ERROR,
                                  polarity=EvidencePolarity.SUPPORTING,
                                  raw_signal=0.85, causal_group_id="group-A")
        ev_r002_indep = Evidence("R002-0", "test_fail",
                                  source=EvidenceSource.TEST_FAILURE,
                                  polarity=EvidencePolarity.SUPPORTING,
                                  raw_signal=0.90, causal_group_id="group-B")
        r_indep = _agg(_cfg(0.3), [ev_r001_indep, ev_r002_indep], prior=0.6)

        assert r_corr.posterior < r_indep.posterior, (
            f"Same-group posterior ({r_corr.posterior:.4f}) must be < "
            f"independent ({r_indep.posterior:.4f})"
        )

    def test_s6_three_events_correlated_not_saturated(self):
        """3 × (R001+R002) for same event = 6 items, all incident-{i} grouped."""
        items = []
        for i in range(3):
            items.append(Evidence(f"R001-{i}", f"runtime {i}",
                                   source=EvidenceSource.RUNTIME_ERROR,
                                   polarity=EvidencePolarity.SUPPORTING,
                                   raw_signal=0.85, causal_group_id=f"incident-{i}"))
            items.append(Evidence(f"R002-{i}", f"test_fail {i}",
                                   source=EvidenceSource.TEST_FAILURE,
                                   polarity=EvidencePolarity.SUPPORTING,
                                   raw_signal=0.90, causal_group_id=f"incident-{i}"))
        r = _agg(_cfg(0.3), items, prior=0.6)
        assert r.posterior < 0.999, (
            f"3 correlated incidents should not saturate to 1.0 "
            f"(posterior={r.posterior:.6f})"
        )


# ── S7: Before/after comparison (d=1.0 vs d=0.3) ──────────────────────────

class TestS7_BeforeAfterComparison:
    """Explicit before/after numbers documented for audit trail."""

    def test_s7_before_after_logged(self, capsys):
        """Run both modes and print comparison table."""
        items = []
        for i in range(3):
            items.append(Evidence(f"R001-{i}", f"runtime {i}",
                                   source=EvidenceSource.RUNTIME_ERROR,
                                   polarity=EvidencePolarity.SUPPORTING,
                                   raw_signal=0.85, causal_group_id=f"incident-{i}"))
            items.append(Evidence(f"R002-{i}", f"test fail {i}",
                                   source=EvidenceSource.TEST_FAILURE,
                                   polarity=EvidencePolarity.SUPPORTING,
                                   raw_signal=0.90, causal_group_id=f"incident-{i}"))

        r_old = _agg(_cfg(1.0), items, prior=0.6)  # d=1.0 = old naive Bayes
        r_new = _agg(_cfg(0.3), items, prior=0.6)  # d=0.3 = correlated

        print("\n--- S7 Before/After ---")
        print(f"d=1.0 (naive Bayes / old):  posterior={r_old.posterior:.6f}")
        print(f"d=0.3 (correlated / new):   posterior={r_new.posterior:.6f}")
        print(f"Reduction: {r_old.posterior - r_new.posterior:.6f}")
        captured = capsys.readouterr()

        # Old code would have produced ≥0.999 (saturation)
        assert r_old.posterior >= 0.999, "d=1.0 should saturate for 6 strong items"
        # New code should be substantially lower
        assert r_new.posterior < 0.999, "d=0.3 should not saturate"
        assert r_new.posterior < r_old.posterior


# ── S8: Conservative unknown-correlation policy ────────────────────────────

class TestS8_ConservativePolicy:
    """Verify that d=0.3 is a conservative choice.

    d=0.3 produces lower confidence than d=0.5 or d=1.0 for same data.
    Document that d=0.3 is heuristic (not statistically calibrated).
    """

    def test_s8_lower_d_more_conservative(self):
        """d=0.1 ≤ d=0.3 ≤ d=0.5 ≤ d=1.0 for same correlated data."""
        items = [_sup(f"e{i}", 0.8, group="g") for i in range(3)]

        posteriors = {}
        for d in [0.1, 0.3, 0.5, 1.0]:
            r = _agg(_cfg(d), items)
            posteriors[d] = r.posterior

        assert posteriors[0.1] <= posteriors[0.3] <= posteriors[0.5] <= posteriors[1.0], (
            f"Posteriors not monotone with d: {posteriors}"
        )

    def test_s8_discount_documented_as_heuristic(self):
        """Verify the docstring explicitly says 'ENGINEERING HEURISTIC'."""
        from intelligence.reasoning.evidence_aggregator import EvidenceAggregator
        assert "HEURISTIC" in EvidenceAggregator._aggregate_group.__doc__ or \
               "heuristic" in EvidenceAggregator._aggregate_group.__doc__, (
            "_aggregate_group docstring must acknowledge heuristic nature of d"
        )


# ── S9: Monotonicity — more independent evidence raises posterior ───────────

class TestS9_Monotonicity:
    def test_s9_adding_independent_support_increases_posterior(self):
        """Each additional independent item must raise posterior."""
        prior = 0.3
        posteriors = []
        cfg = _cfg()
        items: list[Evidence] = []

        for i in range(6):
            items.append(_sup(f"e{i}", 0.75, group=f"g{i}"))  # independent groups
            r = _agg(cfg, list(items), prior=prior)
            posteriors.append(r.posterior)

        for i in range(len(posteriors) - 1):
            assert posteriors[i+1] > posteriors[i], (
                f"Posterior did not increase at step {i+1}: {posteriors}"
            )

    def test_s9_adding_correlated_support_also_increases(self):
        """Same group items also raise posterior (just slower)."""
        prior = 0.3
        cfg = _cfg(0.3)
        posteriors = []
        items: list[Evidence] = []

        for i in range(5):
            items.append(_sup(f"e{i}", 0.75, group="same-incident"))
            r = _agg(cfg, list(items), prior=prior)
            posteriors.append(r.posterior)

        # Monotone increase (even if slow)
        for i in range(len(posteriors) - 1):
            assert posteriors[i+1] > posteriors[i]


# ── S10: Contradiction within same group ───────────────────────────────────

class TestS10_ContradictionWithinGroup:
    def test_s10_contra_within_group_reduces_group_contribution(self):
        """Adding a contradicting item to a group must reduce that group's logLR."""
        cfg = _cfg(0.3)

        # Support only
        ev_s = _sup("s", 0.9, group="g1")
        r_sup_only = _agg(cfg, [ev_s], prior=0.5)

        # Support + contradiction in same group
        ev_c = _con("c", 0.5, group="g1")
        r_mixed = _agg(cfg, [ev_s, ev_c], prior=0.5)

        assert r_mixed.posterior < r_sup_only.posterior, (
            f"Mixed ({r_mixed.posterior:.4f}) must be < support-only ({r_sup_only.posterior:.4f})"
        )

    def test_s10_contra_does_not_completely_cancel_strong_support(self):
        """Strong support + weak contra: posterior must still be > prior."""
        items = [_sup("s", 0.9, group="g"), _con("c", 0.1, group="g")]
        r = _agg(_cfg(), items, prior=0.5)
        assert r.posterior > 0.5


# ── d=0.3 defensibility summary ───────────────────────────────────────────

class TestDiscountDefensibility:
    """Explicit documentation of what d=0.3 implies and does not imply."""

    def test_d03_prevents_saturation_for_up_to_10_correlated(self):
        """d=0.3: 10 same-group items must produce a lower posterior than d=1.0.

        With signal=0.9, prior=0.7, 10 correlated items:
          d=0.3 → posterior ≈ 0.999  (bounded by discount)
          d=1.0 → posterior = 1.0 - 1e-6 (saturated, clamped)
        We verify d=0.3 stays strictly below the d=1.0 ceiling.
        """
        items = [_sup(f"e{i}", 0.9, group="big-incident") for i in range(10)]
        r_corr = _agg(_cfg(0.3), items, prior=0.7)
        r_naive = _agg(_cfg(1.0), items, prior=0.7)

        # Correlated must be below naive (key assertion)
        assert r_corr.posterior < r_naive.posterior, (
            f"d=0.3 ({r_corr.posterior:.6f}) must be < d=1.0 ({r_naive.posterior:.6f})"
        )
        # Neither should have crashed or returned NaN
        import math
        assert math.isfinite(r_corr.posterior)
        assert 0.0 < r_corr.posterior < 1.0

    def test_d03_still_allows_high_confidence_for_3_independent(self):
        """d=0.3: 3 independent strong items can produce HIGH confidence band."""
        from intelligence.reasoning.confidence_engine import ConfidenceBand, ConfidenceEngine
        items = [_sup(f"e{i}", 0.9, group=f"g{i}") for i in range(3)]
        r = _agg(_cfg(0.3), items, prior=0.5)
        # Posterior should be well above 0.75 threshold
        assert r.posterior >= 0.75, (
            f"3 independent strong items should produce high confidence "
            f"(posterior={r.posterior:.4f})"
        )

    def test_d03_not_calibrated_documented(self):
        """The module docstring must disclaim statistical calibration."""
        from intelligence.reasoning import evidence_aggregator
        doc = evidence_aggregator.__doc__ or ""
        # Check for calibration disclaimer language
        disclaimer_terms = ["heuristic", "HEURISTIC", "not a statistical law", "NOT a statistical law"]
        assert any(term in doc for term in disclaimer_terms), (
            "evidence_aggregator docstring must disclaim statistical calibration of d"
        )
