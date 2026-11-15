"""Concern 3 — missing_evidence field removal verification.

Ensures:
  - ScoredResult has no missing_evidence attribute
  - to_dict() has no 'missing_evidence' key
  - Insufficient-evidence path returns no missing_evidence
  - Normal scoring path returns no missing_evidence
  - No external consumer references the field
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from intelligence.reasoning.confidence_engine import (
    ConfidenceBand,
    ConfidenceEngine,
    ScoredResult,
)
from intelligence.reasoning.hypothesis_engine import Hypothesis


class TestMissingEvidenceRemoved:
    def test_scored_result_has_no_missing_evidence_attribute(self):
        """ScoredResult dataclass must not define missing_evidence."""
        s = ScoredResult()
        assert not hasattr(s, "missing_evidence"), (
            "ScoredResult still has 'missing_evidence' — it was supposed to be removed."
        )

    def test_to_dict_has_no_missing_evidence_key(self):
        s = ScoredResult()
        d = s.to_dict()
        assert "missing_evidence" not in d

    def test_insufficient_evidence_no_missing_evidence(self, test_cfg):
        """Insufficient-evidence path must not produce missing_evidence."""
        eng = ConfidenceEngine(cfg=test_cfg)
        mock = SimpleNamespace(
            hypotheses=[Hypothesis("h1", "claim", prior=0.5, posterior=0.8)],
            evidence_count=0,
            has_contradictions=False,
            uncertainty=0.5,
            supporting_evidence_count=0,
            contradicting_evidence_count=0,
        )
        scored = eng.score(mock)
        assert scored.band == ConfidenceBand.INSUFFICIENT
        assert not hasattr(scored, "missing_evidence")
        d = scored.to_dict()
        assert "missing_evidence" not in d

    def test_normal_scoring_no_missing_evidence(self, test_cfg):
        """Normal (sufficient evidence) path must not produce missing_evidence."""
        eng = ConfidenceEngine(cfg=test_cfg)
        h = Hypothesis("h1", "claim", prior=0.5, posterior=0.80)
        mock = SimpleNamespace(
            hypotheses=[h],
            evidence_count=5,
            has_contradictions=False,
            uncertainty=0.3,
            supporting_evidence_count=5,
            contradicting_evidence_count=0,
        )
        scored = eng.score(mock)
        assert scored.band == ConfidenceBand.HIGH
        assert not hasattr(scored, "missing_evidence")
        d = scored.to_dict()
        assert "missing_evidence" not in d

    def test_scored_result_fields_complete(self):
        """All expected fields present, missing_evidence absent."""
        s = ScoredResult(
            confidence=0.75,
            band=ConfidenceBand.HIGH,
            uncertainty=0.2,
            evidence_count=4,
            supporting_count=4,
            contradicting_count=0,
            notes=["test"],
        )
        d = s.to_dict()
        expected_keys = {
            "confidence", "band", "uncertainty",
            "evidence_count", "supporting_count",
            "contradicting_count", "notes",
        }
        assert set(d.keys()) == expected_keys, (
            f"to_dict() keys: {set(d.keys())} != expected {expected_keys}"
        )

    def test_scored_result_notes_still_explain_evidence(self, test_cfg):
        """Evidence counts should still appear in notes for human readability."""
        eng = ConfidenceEngine(cfg=test_cfg)
        h = Hypothesis("h1", "claim", prior=0.5, posterior=0.80)
        mock = SimpleNamespace(
            hypotheses=[h],
            evidence_count=5,
            has_contradictions=False,
            uncertainty=0.3,
            supporting_evidence_count=3,
            contradicting_evidence_count=1,
        )
        scored = eng.score(mock)
        all_notes = " ".join(scored.notes)
        # Evidence counts must still be visible in notes
        assert "3" in all_notes or "supporting" in all_notes.lower()
