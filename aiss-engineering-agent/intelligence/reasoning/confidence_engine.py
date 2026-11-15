"""Confidence engine — translates posterior probabilities into confidence bands.

Distinguishes explicitly between:
    Confidence          : P(H|E) — posterior from Bayesian update
    Evidence strength   : aggregate weighted signal from evidence scorer
    Uncertainty         : epistemic uncertainty estimate
    Contradiction       : presence of opposing evidence

A ScoredResult is INCONCLUSIVE (not just LOW) when:
    - Fewer than min_evidence items were observed, OR
    - Contradiction ratio exceeds 0.5 AND posterior is near 0.5.

We NEVER force a conclusion when evidence is insufficient.

NOTE on missing_evidence:
    This field was removed in P1.0-R1 final gate. The previous value
    (0.0 on normal paths, 1.0 on insufficient-evidence paths) was
    inconsistent — 0.0 falsely implies no evidence is absent.
    No consumer outside this file references this field, so it is
    safe to drop. If a meaningful "evidence coverage" metric is
    needed in a future milestone, it should be computed from a
    defined denominator (e.g. expected signal types) and documented.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config


class ConfidenceBand(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INSUFFICIENT = "INSUFFICIENT"   # Cannot conclude — evidence too thin


@dataclass
class ScoredResult:
    """Final scored result for an intelligence operation.

    Attributes:
        confidence          : Posterior probability of the top hypothesis [0, 1].
        band                : Human-readable confidence classification.
        uncertainty         : Epistemic uncertainty estimate [0, 1].
        evidence_count      : Total evidence items evaluated.
        supporting_count    : Items supporting the top hypothesis.
        contradicting_count : Items contradicting the top hypothesis.
        notes               : Human-readable explanations of the band decision.

    Fields intentionally absent:
        missing_evidence — removed; no defined denominator exists, so any
        value would be arbitrary. See module docstring.
    """

    confidence: float = 0.0
    band: ConfidenceBand = ConfidenceBand.INSUFFICIENT
    uncertainty: float = 1.0
    evidence_count: int = 0
    supporting_count: int = 0
    contradicting_count: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidence": round(self.confidence, 4),
            "band": self.band.value,
            "uncertainty": round(self.uncertainty, 4),
            "evidence_count": self.evidence_count,
            "supporting_count": self.supporting_count,
            "contradicting_count": self.contradicting_count,
            "notes": self.notes,
        }


class ConfidenceEngine:
    """Assigns confidence bands to reasoning results."""

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config

    def score(self, reasoning_result: Any) -> ScoredResult:
        """Compute a ScoredResult from a ReasoningResult.

        Args:
            reasoning_result: A ReasoningResult (duck-typed to avoid circular import).

        Returns:
            ScoredResult with confidence, band, and explanatory notes.
        """
        hypotheses = getattr(reasoning_result, "hypotheses", [])
        evidence_count = getattr(reasoning_result, "evidence_count", 0)
        has_contradictions = getattr(reasoning_result, "has_contradictions", False)
        uncertainty = getattr(reasoning_result, "uncertainty", 1.0)
        supporting_count = getattr(reasoning_result, "supporting_evidence_count", 0)
        contradicting_count = getattr(reasoning_result, "contradicting_evidence_count", 0)

        notes: list[str] = []

        # ── Insufficient evidence check ────────────────────────────────
        if evidence_count < self.cfg.min_evidence_for_conclusion:
            notes.append(
                f"Insufficient evidence: {evidence_count} item(s) observed, "
                f"minimum required = {self.cfg.min_evidence_for_conclusion}. "
                "Cannot commit to a conclusion."
            )
            return ScoredResult(
                confidence=0.0,
                band=ConfidenceBand.INSUFFICIENT,
                uncertainty=1.0,
                evidence_count=evidence_count,
                supporting_count=supporting_count,
                contradicting_count=contradicting_count,
                notes=notes,
            )

        # ── No hypotheses ──────────────────────────────────────────────
        if not hypotheses:
            notes.append("No hypotheses were generated.")
            return ScoredResult(
                confidence=0.0,
                band=ConfidenceBand.INSUFFICIENT,
                uncertainty=1.0,
                evidence_count=evidence_count,
                notes=notes,
            )

        top = hypotheses[0]
        posterior = getattr(top, "posterior", 0.5)

        # ── Contradiction check ────────────────────────────────────────
        contradiction_ratio = contradicting_count / max(evidence_count, 1)
        if contradiction_ratio > 0.5 and abs(posterior - 0.5) < 0.15:
            notes.append(
                f"High contradiction ratio ({contradiction_ratio:.0%}) with "
                f"posterior near 0.5 ({posterior:.3f}). Result is INCONCLUSIVE."
            )
            return ScoredResult(
                confidence=posterior,
                band=ConfidenceBand.INSUFFICIENT,
                uncertainty=uncertainty,
                evidence_count=evidence_count,
                supporting_count=supporting_count,
                contradicting_count=contradicting_count,
                notes=notes,
            )

        # ── Band assignment ────────────────────────────────────────────
        if posterior >= self.cfg.high_confidence_threshold:
            band = ConfidenceBand.HIGH
            notes.append(
                f"Posterior {posterior:.3f} ≥ HIGH threshold "
                f"{self.cfg.high_confidence_threshold}."
            )
        elif posterior >= self.cfg.low_confidence_threshold:
            band = ConfidenceBand.MEDIUM
            notes.append(
                f"Posterior {posterior:.3f} in MEDIUM range "
                f"[{self.cfg.low_confidence_threshold}, "
                f"{self.cfg.high_confidence_threshold})."
            )
        else:
            band = ConfidenceBand.LOW
            notes.append(
                f"Posterior {posterior:.3f} < LOW threshold "
                f"{self.cfg.low_confidence_threshold}."
            )

        if has_contradictions:
            notes.append(
                "Contradicting evidence present — confidence band may be optimistic."
            )

        notes.append(
            f"Evidence: {supporting_count} supporting, "
            f"{contradicting_count} contradicting, "
            f"{evidence_count} total."
        )

        return ScoredResult(
            confidence=posterior,
            band=band,
            uncertainty=uncertainty,
            evidence_count=evidence_count,
            supporting_count=supporting_count,
            contradicting_count=contradicting_count,
            notes=notes,
        )
