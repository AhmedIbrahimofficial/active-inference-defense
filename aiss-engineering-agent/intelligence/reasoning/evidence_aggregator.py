"""Correlation-aware evidence aggregator.

STAGE 4 — BUG-4 fix: Correlated observations from the same underlying event
must NOT be multiplied together as if they were independent.

Architecture:
    Evidence -> Provenance Resolver -> Causal Grouping
             -> Evidence Aggregator -> single effective LR per group
             -> Bayesian InferenceEngine (one LR per independent group)

Mathematical approach (log-likelihood space):
    For each causal group g with evidence items {e_1 .. e_k}:

        log_LR_i = log(LR_i)   for each item

        Group aggregation with correlation discount d ∈ (0, 1]:
            strongest   = argmax |log_LR_i|
            correlated  = remaining items
            group_logLR = log_LR_strongest
                        + d * sum(log_LR_i for i in correlated)

        d = cfg.correlation_discount  (default 0.3)
        This is an ENGINEERING HEURISTIC, not a statistical law.
        The docstring is explicit about this.

    Independent groups (different causal_group_id, or no group):
        Contribute their group_logLR independently.

    Final effective LR:
        effective_LR = exp(sum(group_logLR for all groups))
        Clamped to [exp(-20), exp(20)] for numerical stability.

Special cases:
    - Empty causal_group_id: each item is treated as its own group.
    - Single item group: d not applied (no correlation).
    - Mixed polarity within group: handled correctly in log space
      (supporting LR > 1 → positive logLR; contradicting LR < 1 → negative).
    - Very large or small LRs: clamped per-item at [1e-9, 1e9] before log.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.reasoning.evidence_scorer import Evidence, EvidenceScorer


# ── Group aggregation result ───────────────────────────────────────────────


@dataclass
class GroupAggregation:
    """Result of aggregating one causal group."""
    causal_group_id: str
    evidence_ids: list[str]
    individual_log_lrs: list[float]
    group_log_lr: float
    effective_lr: float
    discount_applied: float      # d value used (0 if single item, else cfg.correlation_discount)
    method: str                  # "single" | "correlated_discount" | "independent"
    trace: list[str] = field(default_factory=list)


@dataclass
class AggregationResult:
    """Full aggregation result for one hypothesis."""
    hypothesis_id: str
    evidence_ids: list[str]
    groups: list[GroupAggregation]
    total_log_lr: float
    effective_lr: float          # exp(total_log_lr), clamped
    prior: float
    posterior: float
    trace: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "evidence_ids": self.evidence_ids,
            "group_count": len(self.groups),
            "total_log_lr": round(self.total_log_lr, 6),
            "effective_lr": round(self.effective_lr, 6),
            "prior": round(self.prior, 6),
            "posterior": round(self.posterior, 6),
            "groups": [
                {
                    "causal_group_id": g.causal_group_id,
                    "evidence_count": len(g.evidence_ids),
                    "group_log_lr": round(g.group_log_lr, 6),
                    "effective_lr": round(g.effective_lr, 6),
                    "discount_applied": round(g.discount_applied, 4),
                    "method": g.method,
                }
                for g in self.groups
            ],
            "trace": self.trace,
        }


# ── Aggregator ─────────────────────────────────────────────────────────────


class EvidenceAggregator:
    """Groups evidence by causal_group_id and produces one effective LR
    per group, preventing correlated observations from inflating posteriors.

    Usage:
        aggregator = EvidenceAggregator(cfg)
        result = aggregator.aggregate(
            hypothesis_id="H:runtime_failure",
            evidence_ids=["R001-0", "R002-0"],
            prior=0.6,
            scorer=scorer,
        )
        # result.posterior is the correlation-corrected posterior
    """

    _LOG_LR_CLAMP = 20.0    # clamp individual log(LR) at ±20 (LR ≈ 5×10^8)
    _EFF_LR_CLAMP = 20.0    # clamp effective group log(LR) at ±20

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config

    # ── Public API ─────────────────────────────────────────────────────

    def aggregate(
        self,
        hypothesis_id: str,
        evidence_ids: list[str],
        prior: float,
        scorer: EvidenceScorer,
        contradiction_penalty: float = 0.0,
    ) -> AggregationResult:
        """Compute a correlation-aware posterior for one hypothesis.

        Args:
            hypothesis_id  : Used for trace labelling.
            evidence_ids   : IDs of evidence items assigned to this hypothesis.
            prior          : P(H) before evidence.
            scorer         : EvidenceScorer containing the evidence items.
            contradiction_penalty: Additional multiplicative penalty (0 = none).

        Returns:
            AggregationResult with .posterior and full audit trail.
        """
        trace: list[str] = []
        trace.append(f"[Aggregator] H={hypothesis_id} prior={prior:.4f} "
                     f"evidence_ids={len(evidence_ids)}")

        # Resolve evidence items (skip missing IDs, log them)
        resolved: list[Evidence] = []
        for eid in evidence_ids:
            ev = scorer.get(eid)
            if ev is None:
                trace.append(f"  [WARN] evidence_id={eid} NOT FOUND — skipped")
            else:
                resolved.append(ev)

        if not resolved:
            trace.append("  No resolved evidence. Posterior = prior.")
            return self._make_result(hypothesis_id, evidence_ids, [], prior, prior, 0.0, trace)

        # Group by causal_group_id
        groups_map: dict[str, list[Evidence]] = defaultdict(list)
        for ev in resolved:
            key = ev.causal_group_id if ev.causal_group_id else ev.evidence_id
            groups_map[key].append(ev)

        trace.append(f"  Causal groups: {len(groups_map)} "
                     f"({sum(len(v) for v in groups_map.values())} total items)")

        # Aggregate each group
        group_results: list[GroupAggregation] = []
        total_log_lr = 0.0

        for group_key, group_items in sorted(groups_map.items()):
            ga = self._aggregate_group(group_key, group_items, trace)
            group_results.append(ga)
            total_log_lr += ga.group_log_lr
            trace.append(f"  Group '{group_key[:30]}': {len(group_items)} items, "
                         f"method={ga.method}, group_logLR={ga.group_log_lr:.4f}, "
                         f"eff_LR={ga.effective_lr:.4f}")

        # Clamp total_log_lr
        total_log_lr = max(-self._EFF_LR_CLAMP * 2, min(self._EFF_LR_CLAMP * 2, total_log_lr))
        effective_lr = math.exp(total_log_lr)
        trace.append(f"  Total log(LR)={total_log_lr:.4f}, effective_LR={effective_lr:.6f}")

        # Compute posterior via odds
        prior_clamped = max(1e-6, min(1.0 - 1e-6, prior))
        prior_odds = prior_clamped / (1.0 - prior_clamped)
        posterior_odds = prior_odds * effective_lr
        posterior = posterior_odds / (1.0 + posterior_odds)
        trace.append(f"  prior_odds={prior_odds:.4f}, posterior_odds={posterior_odds:.4f}, "
                     f"posterior_before_penalty={posterior:.4f}")

        # Apply contradiction penalty
        if contradiction_penalty > 0.0:
            posterior = posterior * (1.0 - contradiction_penalty)
            trace.append(f"  Contradiction penalty ×(1-{contradiction_penalty:.2f}) "
                         f"→ posterior={posterior:.4f}")

        # Final clamp
        posterior = max(1e-6, min(1.0 - 1e-6, posterior))
        trace.append(f"  Final posterior={posterior:.4f}")

        return self._make_result(
            hypothesis_id, evidence_ids, group_results,
            prior, posterior, total_log_lr, trace,
        )

    # ── Internal group aggregation ─────────────────────────────────────

    def _aggregate_group(
        self, group_key: str, items: list[Evidence], parent_trace: list[str]
    ) -> GroupAggregation:
        """Aggregate a causal group into a single log(LR) contribution.

        Single item: no discount needed.
        Multiple items: keep the strongest logLR, discount the rest.

        Discount parameter d (cfg.correlation_discount ∈ (0, 1]):
            d = 1.0 means full independence (reverts to standard Naive Bayes).
            d = 0.0 means only strongest item counts.
            d = 0.3 (default) is a conservative heuristic.

        This is an ENGINEERING HEURISTIC.  d is NOT a calibrated probability.
        """
        log_lrs = []
        for ev in items:
            lr_raw = ev.likelihood_ratio
            lr_clamped = max(1e-9, min(1e9, lr_raw))
            log_lrs.append(math.log(lr_clamped))

        if len(items) == 1:
            group_log_lr = log_lrs[0]
            eff_lr = math.exp(max(-self._EFF_LR_CLAMP, min(self._EFF_LR_CLAMP, group_log_lr)))
            return GroupAggregation(
                causal_group_id=group_key,
                evidence_ids=[ev.evidence_id for ev in items],
                individual_log_lrs=log_lrs,
                group_log_lr=group_log_lr,
                effective_lr=eff_lr,
                discount_applied=0.0,
                method="single",
                trace=[],
            )

        # Multiple items — find strongest by absolute value
        abs_lrs = [abs(x) for x in log_lrs]
        strongest_idx = max(range(len(log_lrs)), key=lambda i: abs_lrs[i])
        strongest_log_lr = log_lrs[strongest_idx]
        remaining_log_lrs = [v for i, v in enumerate(log_lrs) if i != strongest_idx]

        d = self.cfg.correlation_discount
        group_log_lr = strongest_log_lr + d * sum(remaining_log_lrs)

        # Clamp group contribution
        group_log_lr = max(-self._EFF_LR_CLAMP, min(self._EFF_LR_CLAMP, group_log_lr))
        eff_lr = math.exp(group_log_lr)

        return GroupAggregation(
            causal_group_id=group_key,
            evidence_ids=[ev.evidence_id for ev in items],
            individual_log_lrs=log_lrs,
            group_log_lr=group_log_lr,
            effective_lr=eff_lr,
            discount_applied=d,
            method="correlated_discount",
            trace=[],
        )

    def _make_result(
        self,
        hypothesis_id: str,
        evidence_ids: list[str],
        groups: list[GroupAggregation],
        prior: float,
        posterior: float,
        total_log_lr: float,
        trace: list[str],
    ) -> AggregationResult:
        return AggregationResult(
            hypothesis_id=hypothesis_id,
            evidence_ids=evidence_ids,
            groups=groups,
            total_log_lr=total_log_lr,
            effective_lr=math.exp(max(-self._EFF_LR_CLAMP * 2,
                                      min(self._EFF_LR_CLAMP * 2, total_log_lr))),
            prior=prior,
            posterior=posterior,
            trace=trace,
        )
