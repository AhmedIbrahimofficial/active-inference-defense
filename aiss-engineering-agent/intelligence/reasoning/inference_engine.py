"""Inference engine — Bayesian evidence updating and rule evaluation.

STAGE 4 integration: bayesian_update() now delegates to EvidenceAggregator
for correlation-aware LR computation, replacing the naive product of all LRs.

Mathematical contract (unchanged from P1.0, now correctly implemented):
    Evidence is grouped by causal_group_id before Bayesian update.
    Independent groups contribute separately.
    Correlated observations within a group are discounted.
    Contradiction penalty fires when hypothesis.contradicted_by is non-empty.
    All of this is now wired correctly through the pipeline.

See evidence_aggregator.py for the aggregation math details.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.reasoning.evidence_scorer import Evidence, EvidencePolarity, EvidenceScorer
from intelligence.reasoning.hypothesis_engine import Hypothesis


@dataclass
class RuleMatch:
    """Result of evaluating one deterministic rule."""

    rule_id: str
    description: str
    matched: bool
    evidence_generated: list[Evidence] = field(default_factory=list)
    trace_entry: str = ""


@dataclass
class InferenceResult:
    """Result of running the inference engine on one hypothesis."""

    hypothesis_id: str
    prior: float
    posterior: float
    likelihood_ratios: list[float] = field(default_factory=list)
    rule_matches: list[RuleMatch] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    has_contradictions: bool = False
    contradiction_penalty_applied: float = 0.0
    aggregation_trace: list[str] = field(default_factory=list)


class InferenceEngine:
    """Applies correlation-aware Bayesian updating and rule evaluation.

    Stateless — same inputs produce same outputs (deterministic).
    """

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config
        # Lazy import to avoid circular at module load time
        self._aggregator: Any | None = None

    def _get_aggregator(self) -> Any:
        if self._aggregator is None:
            from intelligence.reasoning.evidence_aggregator import EvidenceAggregator
            self._aggregator = EvidenceAggregator(cfg=self.cfg)
        return self._aggregator

    # ── Bayesian update (STAGE 4 — correlation-aware) ──────────────────

    def bayesian_update(
        self,
        hypothesis: Hypothesis,
        scorer: EvidenceScorer,
    ) -> InferenceResult:
        """Update a hypothesis posterior using correlation-aware Bayesian combining.

        Steps:
        1. Determine contradiction penalty from hypothesis.contradicted_by.
        2. Delegate to EvidenceAggregator which:
           a. Groups evidence by causal_group_id.
           b. Applies discount d to correlated observations within a group.
           c. Multiplies independent groups' log(LR) values.
           d. Converts total log(LR) to posterior via odds.
        3. Aggregator also applies contradiction_penalty internally.
        4. Result is clamped to [1e-6, 1-1e-6].

        Assumption note:
            Independent groups are still assumed conditionally independent.
            Correlated observations within a group are discounted by
            cfg.correlation_discount (heuristic, NOT a statistical law).
        """
        trace: list[str] = []
        agg = self._get_aggregator()

        # Contradiction penalty fires iff hypothesis.contradicted_by is non-empty.
        # (BUG-3 fix: ReasoningEngine now populates contradicted_by before this call.)
        penalty = self.cfg.contradiction_penalty if hypothesis.contradicted_by else 0.0
        has_contradictions = bool(hypothesis.contradicted_by)

        trace.append(
            f"InferenceEngine: H={hypothesis.hypothesis_id} "
            f"prior={hypothesis.prior:.4f} "
            f"evidence_ids={len(hypothesis.evidence_ids)} "
            f"contradicted_by={len(hypothesis.contradicted_by)} "
            f"penalty={penalty:.2f}"
        )

        result = agg.aggregate(
            hypothesis_id=hypothesis.hypothesis_id,
            evidence_ids=hypothesis.evidence_ids,
            prior=hypothesis.prior,
            scorer=scorer,
            contradiction_penalty=penalty,
        )

        trace.extend(result.trace)
        trace.append(
            f"  → posterior={result.posterior:.4f} "
            f"(effective_LR={result.effective_lr:.4f})"
        )

        # Build LR list for backward compat (one per group effective LR)
        lr_list = [g.effective_lr for g in result.groups]

        return InferenceResult(
            hypothesis_id=hypothesis.hypothesis_id,
            prior=hypothesis.prior,
            posterior=result.posterior,
            likelihood_ratios=lr_list,
            trace=trace,
            has_contradictions=has_contradictions,
            contradiction_penalty_applied=penalty,
            aggregation_trace=result.trace,
        )

    # ── Deterministic rule evaluation ──────────────────────────────────

    def evaluate_rules(
        self,
        rules: list[dict[str, Any]],
        context_facts: dict[str, Any],
    ) -> list[RuleMatch]:
        """Evaluate deterministic IF-THEN rules.

        Rule dict schema:
            rule_id, description, condition(facts)->bool,
            evidence_factory(facts)->list[Evidence]
        """
        matches: list[RuleMatch] = []
        for rule in rules:
            rule_id = rule.get("rule_id", "unknown")
            description = rule.get("description", "")
            condition = rule.get("condition")
            evidence_factory = rule.get("evidence_factory")

            if condition is None:
                continue

            try:
                matched = bool(condition(context_facts))
            except Exception as exc:
                matches.append(RuleMatch(
                    rule_id=rule_id, description=description, matched=False,
                    trace_entry=f"Rule {rule_id} evaluation error: {exc}",
                ))
                continue

            generated: list[Evidence] = []
            if matched and evidence_factory:
                try:
                    generated = list(evidence_factory(context_facts))
                except Exception:
                    generated = []

            matches.append(RuleMatch(
                rule_id=rule_id,
                description=description,
                matched=matched,
                evidence_generated=generated,
                trace_entry=f"Rule '{rule_id}': {'MATCHED' if matched else 'no match'}",
            ))

        return matches

    # ── Uncertainty estimation (unchanged from P1.0) ───────────────────

    def estimate_uncertainty(
        self,
        posterior: float,
        evidence_count: int,
        has_contradictions: bool,
    ) -> float:
        """Heuristic epistemic uncertainty scalar ∈ [0, 1].

        Higher = more uncertain.
        NOT a calibrated probability.
        """
        base = 1.0 - abs(2.0 * posterior - 1.0)
        discount = 1.0 / (1.0 + evidence_count * 0.3)
        contradiction_boost = 0.2 if has_contradictions else 0.0
        return min(1.0, base * discount + contradiction_boost)
