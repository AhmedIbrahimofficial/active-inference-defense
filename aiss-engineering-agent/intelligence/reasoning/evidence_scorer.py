"""Evidence models, provenance, and evidence relevance scoring.

STAGE 1 — Evidence Provenance Architecture (P1.0 Reliability Engineering)

Key changes from P1.0 original:
  - Evidence now carries full provenance: source_event_id, causal_group_id,
    source_type (EvidenceSourceType), direction, likelihood_ratio cache.
  - EvidenceScorer.add() rejects duplicate IDs (no silent overwrite).
  - EvidenceScorer exposes hypothesis-scoped contradiction lookup.
  - EvidenceLink model makes evidence→hypothesis association explicit.
  - _SOURCE_RELIABILITY preserved; strength formula unchanged.

Scoring taxonomy (unchanged):
    strength       : signal × source_reliability × relevance  [0, 1]
    likelihood_ratio: P(E|H) / P(E|¬H)  — Bayesian update weight
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


# ── Enums ──────────────────────────────────────────────────────────────────


class EvidencePolarity(str, Enum):
    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"
    NEUTRAL = "neutral"


class EvidenceSourceType(str, Enum):
    """High-level source category for provenance tracking."""
    RUNTIME = "runtime"
    TEST = "test"
    CODE = "code"
    LOG = "log"
    CONFIGURATION = "configuration"
    DEPENDENCY = "dependency"
    HISTORICAL = "historical"
    INFERRED = "inferred"
    CALLER_PROVIDED = "caller_provided"


class EvidenceSource(str, Enum):
    """Fine-grained evidence origin (backward-compatible with P1.0)."""
    TEST_FAILURE = "test_failure"
    TEST_PASS = "test_pass"
    STATIC_ANALYSIS = "static_analysis"
    RUNTIME_ERROR = "runtime_error"
    FILE_MODIFICATION = "file_modification"
    DEPENDENCY_CHANGE = "dependency_change"
    HISTORICAL_INCIDENT = "historical_incident"
    COVERAGE_GAP = "coverage_gap"
    RULE_MATCH = "rule_match"
    CALLER_PROVIDED = "caller_provided"


# Source reliability coefficients — heuristic weights, NOT calibrated probabilities.
_SOURCE_RELIABILITY: dict[EvidenceSource, float] = {
    EvidenceSource.TEST_FAILURE: 0.90,
    EvidenceSource.TEST_PASS: 0.85,
    EvidenceSource.RUNTIME_ERROR: 0.88,
    EvidenceSource.STATIC_ANALYSIS: 0.70,
    EvidenceSource.FILE_MODIFICATION: 0.60,
    EvidenceSource.DEPENDENCY_CHANGE: 0.65,
    EvidenceSource.HISTORICAL_INCIDENT: 0.75,
    EvidenceSource.COVERAGE_GAP: 0.55,
    EvidenceSource.RULE_MATCH: 0.80,
    EvidenceSource.CALLER_PROVIDED: 0.50,
}

# Map fine-grained source to high-level source type
_SOURCE_TO_TYPE: dict[EvidenceSource, EvidenceSourceType] = {
    EvidenceSource.TEST_FAILURE: EvidenceSourceType.TEST,
    EvidenceSource.TEST_PASS: EvidenceSourceType.TEST,
    EvidenceSource.STATIC_ANALYSIS: EvidenceSourceType.CODE,
    EvidenceSource.RUNTIME_ERROR: EvidenceSourceType.RUNTIME,
    EvidenceSource.FILE_MODIFICATION: EvidenceSourceType.CODE,
    EvidenceSource.DEPENDENCY_CHANGE: EvidenceSourceType.DEPENDENCY,
    EvidenceSource.HISTORICAL_INCIDENT: EvidenceSourceType.HISTORICAL,
    EvidenceSource.COVERAGE_GAP: EvidenceSourceType.CODE,
    EvidenceSource.RULE_MATCH: EvidenceSourceType.INFERRED,
    EvidenceSource.CALLER_PROVIDED: EvidenceSourceType.CALLER_PROVIDED,
}


class DuplicateEvidenceError(ValueError):
    """Raised when an evidence item with the same ID is added twice."""


# ── Evidence model ─────────────────────────────────────────────────────────


@dataclass
class Evidence:
    """A single observation that bears on one or more hypotheses.

    Provenance fields (STAGE 1 additions):
        source_event_id  : ID of the originating runtime/test event.
        causal_group_id  : Groups observations from the same underlying incident.
                           Used by the correlation-aware aggregator (STAGE 4).
                           None means unknown — treated conservatively.
        source_type      : High-level category for grouping and display.
        timestamp        : ISO-8601 creation time.
        provenance       : Free-form dict for derivation details.
    """

    evidence_id: str
    description: str
    source: EvidenceSource = EvidenceSource.CALLER_PROVIDED
    polarity: EvidencePolarity = EvidencePolarity.NEUTRAL
    raw_signal: float = 0.5
    relevance: float = 1.0

    # ── Provenance (STAGE 1) ───────────────────────────────────────────
    source_event_id: str = ""
    causal_group_id: str = ""   # empty string = no group / unknown
    source_type: EvidenceSourceType = EvidenceSourceType.CALLER_PROVIDED
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    provenance: dict[str, Any] = field(default_factory=dict)

    # ── Legacy raw payload (backward compat) ──────────────────────────
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.raw_signal = max(0.0, min(1.0, self.raw_signal))
        self.relevance = max(0.0, min(1.0, self.relevance))
        # Auto-fill source_type from source if not explicitly provided
        if self.source_type == EvidenceSourceType.CALLER_PROVIDED and self.source != EvidenceSource.CALLER_PROVIDED:
            self.source_type = _SOURCE_TO_TYPE.get(self.source, EvidenceSourceType.CALLER_PROVIDED)

    @property
    def source_reliability(self) -> float:
        return _SOURCE_RELIABILITY.get(self.source, 0.5)

    @property
    def strength(self) -> float:
        """signal × source_reliability × relevance  ∈ [0, 1].

        NOT a probability. Used to weight evidence in scoring.
        """
        return self.raw_signal * self.source_reliability * self.relevance

    @property
    def likelihood_ratio(self) -> float:
        """P(E|H) / P(E|¬H) computed from strength and polarity.

        Formula (see evidence_scorer.py docstring for derivation):
          s = strength
          P(E|H)  = 0.5 + 0.5*s
          P(E|¬H) = max(0.5 - 0.4*s, 1e-9)
          LR_supporting = P(E|H) / P(E|¬H)
          LR_contradicting = 1 / LR_supporting
          LR_neutral = 1.0
        """
        s = self.strength
        if self.polarity == EvidencePolarity.NEUTRAL or s == 0.0:
            return 1.0
        p_h = 0.5 + 0.5 * s
        p_nh = max(0.5 - 0.4 * s, 1e-9)
        lr = p_h / p_nh
        if self.polarity == EvidencePolarity.CONTRADICTING:
            lr = 1.0 / lr
        return max(1e-9, lr)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "description": self.description,
            "source": self.source.value,
            "source_type": self.source_type.value,
            "polarity": self.polarity.value,
            "raw_signal": round(self.raw_signal, 4),
            "relevance": round(self.relevance, 4),
            "strength": round(self.strength, 4),
            "likelihood_ratio": round(self.likelihood_ratio, 6),
            "source_event_id": self.source_event_id,
            "causal_group_id": self.causal_group_id,
            "timestamp": self.timestamp,
            "provenance": self.provenance,
        }


# ── Evidence-to-hypothesis link ────────────────────────────────────────────


@dataclass
class EvidenceLink:
    """Explicit association between an evidence item and a hypothesis.

    An observation MAY relate to multiple hypotheses.  This link records
    the direction and relevance for each hypothesis independently.

    direction must match evidence polarity from the hypothesis's perspective.
    """

    evidence_id: str
    hypothesis_id: str
    direction: EvidencePolarity      # SUPPORTS or CONTRADICTS from this hypothesis's view
    relevance: float = 1.0           # 0..1

    def __post_init__(self) -> None:
        self.relevance = max(0.0, min(1.0, self.relevance))

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "hypothesis_id": self.hypothesis_id,
            "direction": self.direction.value,
            "relevance": round(self.relevance, 4),
        }


# ── EvidenceScorer ─────────────────────────────────────────────────────────


class EvidenceScorer:
    """Registry + scoring engine for evidence items.

    STAGE 1 changes:
    - add() raises DuplicateEvidenceError on duplicate IDs (no silent overwrite).
    - add_or_skip() for idempotent callers.
    - get_contradicting_for_hypothesis() returns evidence items that
      contradict a specific hypothesis (used by BUG-3 fix in ReasoningEngine).
    - likelihood_ratio() preserved (delegates to ev.likelihood_ratio property).
    - All other public methods preserved for backward compat.
    """

    def __init__(self) -> None:
        self._evidence: dict[str, Evidence] = {}
        # EvidenceLink store: (evidence_id, hypothesis_id) -> EvidenceLink
        self._links: dict[tuple[str, str], EvidenceLink] = {}

    # ── Registration ───────────────────────────────────────────────────

    def add(self, ev: Evidence) -> None:
        """Register an evidence item.

        Raises DuplicateEvidenceError if evidence_id already exists.
        Use add_or_skip() for idempotent inserts.
        """
        if ev.evidence_id in self._evidence:
            raise DuplicateEvidenceError(
                f"Evidence '{ev.evidence_id}' already registered. "
                "Use add_or_skip() for idempotent inserts or choose a unique ID."
            )
        self._evidence[ev.evidence_id] = ev

    def add_or_skip(self, ev: Evidence) -> bool:
        """Register evidence if ID is not already present.

        Returns True if added, False if skipped.
        """
        if ev.evidence_id in self._evidence:
            return False
        self._evidence[ev.evidence_id] = ev
        return True

    def get(self, evidence_id: str) -> Evidence | None:
        return self._evidence.get(evidence_id)

    @property
    def all_evidence(self) -> list[Evidence]:
        return list(self._evidence.values())

    def supporting(self) -> list[Evidence]:
        return [e for e in self._evidence.values()
                if e.polarity == EvidencePolarity.SUPPORTING]

    def contradicting(self) -> list[Evidence]:
        return [e for e in self._evidence.values()
                if e.polarity == EvidencePolarity.CONTRADICTING]

    # ── Evidence-hypothesis links (STAGE 1) ────────────────────────────

    def link(self, lnk: EvidenceLink) -> None:
        """Register an explicit evidence-to-hypothesis association."""
        self._links[(lnk.evidence_id, lnk.hypothesis_id)] = lnk

    def get_links_for_hypothesis(self, hypothesis_id: str) -> list[EvidenceLink]:
        """Return all links for a given hypothesis."""
        return [lnk for (_, hid), lnk in self._links.items() if hid == hypothesis_id]

    def get_supporting_for_hypothesis(self, hypothesis_id: str) -> list[Evidence]:
        """Evidence items that SUPPORT a specific hypothesis via explicit links."""
        result = []
        for lnk in self.get_links_for_hypothesis(hypothesis_id):
            if lnk.direction == EvidencePolarity.SUPPORTING:
                ev = self.get(lnk.evidence_id)
                if ev:
                    result.append(ev)
        return result

    def get_contradicting_for_hypothesis(self, hypothesis_id: str) -> list[Evidence]:
        """Evidence items that CONTRADICT a specific hypothesis via explicit links.

        This is the key API for BUG-3 fix — ReasoningEngine calls this to
        populate hypothesis.contradicted_by before inference.
        """
        result = []
        for lnk in self.get_links_for_hypothesis(hypothesis_id):
            if lnk.direction == EvidencePolarity.CONTRADICTING:
                ev = self.get(lnk.evidence_id)
                if ev and ev.strength > 0.05:   # ignore near-zero strength
                    result.append(ev)
        return result

    # ── Likelihood ratio (backward compat) ────────────────────────────

    def likelihood_ratio(self, ev: Evidence) -> float:
        """Delegate to ev.likelihood_ratio property."""
        return ev.likelihood_ratio

    # ── Contradiction detection ────────────────────────────────────────

    def find_contradictions(self) -> list[tuple[str, str]]:
        """Cross-product pairs of strong supporting × contradicting evidence.

        Returns (supporting_id, contradicting_id) pairs.
        Threshold: strength > 0.1 on both sides.
        """
        contradictions: list[tuple[str, str]] = []
        sup = [e for e in self.supporting() if e.strength > 0.1]
        con = [e for e in self.contradicting() if e.strength > 0.1]
        for s_ev in sup:
            for c_ev in con:
                contradictions.append((s_ev.evidence_id, c_ev.evidence_id))
        return contradictions

    # ── Aggregate scoring ──────────────────────────────────────────────

    def aggregate_strength(self) -> dict[str, float]:
        sup_total = sum(e.strength for e in self.supporting())
        con_total = sum(e.strength for e in self.contradicting())
        pairs = len(self.find_contradictions())
        return {
            "supporting_strength": round(sup_total, 4),
            "contradicting_strength": round(con_total, 4),
            "net_strength": round(sup_total - con_total, 4),
            "evidence_count": len(self._evidence),
            "contradiction_pairs": pairs,
        }
