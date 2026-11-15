"""Hypothesis models and hypothesis engine.

A hypothesis is a testable claim about the engineering context
(e.g. "this file is the root cause of a test failure").
Each hypothesis is scored by the evidence available.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class HypothesisStatus(str, Enum):
    ACTIVE = "active"           # Still being evaluated
    SUPPORTED = "supported"     # Evidence tilts toward true
    REFUTED = "refuted"         # Evidence tilts toward false
    INCONCLUSIVE = "inconclusive"  # Insufficient evidence


@dataclass
class Hypothesis:
    """A ranked hypothesis about the engineering context.

    Attributes:
        hypothesis_id: Unique string identifier.
        claim: Human-readable claim statement.
        prior: Prior probability P(H) before observing evidence (0-1).
        posterior: Updated probability P(H|E) after evidence (0-1).
        status: Current evaluation status.
        evidence_ids: IDs of evidence items supporting/refuting this hypothesis.
        contradicted_by: IDs of evidence items contradicting this hypothesis.
        attributes: Arbitrary additional metadata.
    """

    hypothesis_id: str
    claim: str
    prior: float = 0.5          # Uniform prior by default
    posterior: float = 0.5
    status: HypothesisStatus = HypothesisStatus.ACTIVE
    evidence_ids: list[str] = field(default_factory=list)
    contradicted_by: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "claim": self.claim,
            "prior": round(self.prior, 6),
            "posterior": round(self.posterior, 6),
            "status": self.status.value,
            "evidence_count": len(self.evidence_ids),
            "contradiction_count": len(self.contradicted_by),
            "attributes": self.attributes,
        }


class HypothesisEngine:
    """Creates and manages hypotheses for a reasoning operation."""

    def __init__(self) -> None:
        self._hypotheses: dict[str, Hypothesis] = {}

    # ── Hypothesis creation ────────────────────────────────────────────

    def add(self, hypothesis: Hypothesis) -> None:
        """Register a hypothesis."""
        self._hypotheses[hypothesis.hypothesis_id] = hypothesis

    def create(
        self,
        hypothesis_id: str,
        claim: str,
        prior: float = 0.5,
        attributes: dict[str, Any] | None = None,
    ) -> Hypothesis:
        """Create and register a new hypothesis.

        prior is clamped to [0.001, 0.999] to avoid degenerate Bayesian math.
        """
        prior = max(0.001, min(0.999, prior))
        h = Hypothesis(
            hypothesis_id=hypothesis_id,
            claim=claim,
            prior=prior,
            posterior=prior,
            attributes=attributes or {},
        )
        self.add(h)
        return h

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        return self._hypotheses.get(hypothesis_id)

    @property
    def all_hypotheses(self) -> list[Hypothesis]:
        return list(self._hypotheses.values())

    # ── Ranking ────────────────────────────────────────────────────────

    def rank(self) -> list[Hypothesis]:
        """Return hypotheses sorted by posterior probability descending.

        Ties are broken by:
        1. Fewer contradictions first.
        2. More supporting evidence first.
        3. hypothesis_id lexicographic (deterministic).
        """
        return sorted(
            self._hypotheses.values(),
            key=lambda h: (
                -h.posterior,
                len(h.contradicted_by),
                -len(h.evidence_ids),
                h.hypothesis_id,
            ),
        )

    def top(self) -> Hypothesis | None:
        """Return the highest-ranked hypothesis, or None if empty."""
        ranked = self.rank()
        return ranked[0] if ranked else None

    # ── Status resolution ──────────────────────────────────────────────

    def resolve_statuses(
        self,
        high_threshold: float,
        low_threshold: float,
        min_evidence: int,
    ) -> None:
        """Set status on each hypothesis based on posterior and evidence count."""
        for h in self._hypotheses.values():
            evidence_count = len(h.evidence_ids)
            if evidence_count < min_evidence:
                h.status = HypothesisStatus.INCONCLUSIVE
            elif h.posterior >= high_threshold and not h.contradicted_by:
                h.status = HypothesisStatus.SUPPORTED
            elif h.posterior < low_threshold:
                h.status = HypothesisStatus.REFUTED
            elif h.contradicted_by:
                # Has evidence but also contradictions
                h.status = HypothesisStatus.INCONCLUSIVE
            else:
                h.status = HypothesisStatus.ACTIVE
