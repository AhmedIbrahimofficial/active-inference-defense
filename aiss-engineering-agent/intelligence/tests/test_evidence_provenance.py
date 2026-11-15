"""STAGE 1 + STAGE 3 tests — Evidence provenance and BUG-2 fix.

Covers:
- EvidenceSourceType presence on Evidence objects
- causal_group_id and source_event_id fields
- DuplicateEvidenceError on add()
- add_or_skip() idempotency
- EvidenceLink model and scorer.link() / get_contradicting_for_hypothesis()
- Cross-hypothesis evidence isolation (BUG-2)
- Evidence ownership map (_HYPOTHESIS_EVIDENCE_MAP)
"""

from __future__ import annotations

import pytest

from intelligence.reasoning.evidence_scorer import (
    DuplicateEvidenceError,
    Evidence,
    EvidenceLink,
    EvidencePolarity,
    EvidenceScorer,
    EvidenceSource,
    EvidenceSourceType,
)


# ── Evidence model ─────────────────────────────────────────────────────────


class TestEvidenceProvenance:
    def test_source_type_auto_filled(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8)
        assert ev.source_type == EvidenceSourceType.TEST

    def test_runtime_error_maps_to_runtime_type(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.RUNTIME_ERROR,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8)
        assert ev.source_type == EvidenceSourceType.RUNTIME

    def test_causal_group_id_default_empty(self):
        ev = Evidence("e1", "desc")
        assert ev.causal_group_id == ""

    def test_causal_group_id_set(self):
        ev = Evidence("e1", "desc", causal_group_id="incident-0")
        assert ev.causal_group_id == "incident-0"

    def test_source_event_id_set(self):
        ev = Evidence("e1", "desc", source_event_id="event-42")
        assert ev.source_event_id == "event-42"

    def test_provenance_dict(self):
        ev = Evidence("e1", "desc", provenance={"rule": "R001", "index": 0})
        assert ev.provenance["rule"] == "R001"

    def test_to_dict_contains_provenance_fields(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7,
                      causal_group_id="incident-0", source_event_id="ev-0")
        d = ev.to_dict()
        assert "causal_group_id" in d
        assert "source_event_id" in d
        assert "source_type" in d
        assert "likelihood_ratio" in d

    def test_likelihood_ratio_property_supporting(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.9)
        assert ev.likelihood_ratio > 1.0

    def test_likelihood_ratio_property_contradicting(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.TEST_PASS,
                      polarity=EvidencePolarity.CONTRADICTING, raw_signal=0.9)
        assert ev.likelihood_ratio < 1.0

    def test_likelihood_ratio_property_neutral(self):
        ev = Evidence("e1", "desc", source=EvidenceSource.STATIC_ANALYSIS,
                      polarity=EvidencePolarity.NEUTRAL, raw_signal=0.8)
        assert ev.likelihood_ratio == 1.0


# ── EvidenceScorer duplicate handling ─────────────────────────────────────


class TestEvidenceScorerDuplicates:
    def test_add_raises_on_duplicate_id(self):
        scorer = EvidenceScorer()
        ev = Evidence("e1", "first", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7)
        scorer.add(ev)
        ev2 = Evidence("e1", "second", source=EvidenceSource.TEST_FAILURE,
                       polarity=EvidencePolarity.SUPPORTING, raw_signal=0.5)
        with pytest.raises(DuplicateEvidenceError):
            scorer.add(ev2)

    def test_add_or_skip_returns_false_on_duplicate(self):
        scorer = EvidenceScorer()
        ev = Evidence("e1", "first", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7)
        scorer.add(ev)
        ev2 = Evidence("e1", "second", source=EvidenceSource.STATIC_ANALYSIS,
                       polarity=EvidencePolarity.SUPPORTING, raw_signal=0.5)
        result = scorer.add_or_skip(ev2)
        assert result is False

    def test_add_or_skip_first_value_preserved(self):
        scorer = EvidenceScorer()
        ev = Evidence("e1", "original", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.9)
        scorer.add(ev)
        scorer.add_or_skip(Evidence("e1", "duplicate", source=EvidenceSource.STATIC_ANALYSIS,
                                    polarity=EvidencePolarity.SUPPORTING, raw_signal=0.1))
        # Original value preserved
        assert scorer.get("e1").raw_signal == pytest.approx(0.9)

    def test_add_or_skip_returns_true_for_new(self):
        scorer = EvidenceScorer()
        ev = Evidence("e1", "new", source=EvidenceSource.TEST_FAILURE,
                      polarity=EvidencePolarity.SUPPORTING, raw_signal=0.7)
        result = scorer.add_or_skip(ev)
        assert result is True


# ── EvidenceLink and hypothesis-scoped contradiction ──────────────────────


class TestEvidenceLinkAndContradiction:
    def test_link_registers_correctly(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("e1", "supporting", source=EvidenceSource.TEST_FAILURE,
                            polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8))
        scorer.link(EvidenceLink("e1", "H:runtime_failure",
                                  EvidencePolarity.SUPPORTING, relevance=1.0))
        links = scorer.get_links_for_hypothesis("H:runtime_failure")
        assert len(links) == 1
        assert links[0].evidence_id == "e1"

    def test_get_supporting_for_hypothesis(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("e1", "sup", source=EvidenceSource.TEST_FAILURE,
                            polarity=EvidencePolarity.SUPPORTING, raw_signal=0.8))
        scorer.add(Evidence("e2", "other", source=EvidenceSource.STATIC_ANALYSIS,
                            polarity=EvidencePolarity.SUPPORTING, raw_signal=0.5))
        scorer.link(EvidenceLink("e1", "H:runtime_failure", EvidencePolarity.SUPPORTING))
        # e2 not linked to H:runtime_failure
        sup = scorer.get_supporting_for_hypothesis("H:runtime_failure")
        assert len(sup) == 1
        assert sup[0].evidence_id == "e1"

    def test_get_contradicting_for_hypothesis(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("c1", "contra", source=EvidenceSource.TEST_PASS,
                            polarity=EvidencePolarity.CONTRADICTING, raw_signal=0.8))
        scorer.link(EvidenceLink("c1", "H:runtime_failure", EvidencePolarity.CONTRADICTING))
        contra = scorer.get_contradicting_for_hypothesis("H:runtime_failure")
        assert len(contra) == 1
        assert contra[0].evidence_id == "c1"

    def test_contradicting_for_different_hypothesis_not_returned(self):
        scorer = EvidenceScorer()
        scorer.add(Evidence("c1", "contra", source=EvidenceSource.TEST_PASS,
                            polarity=EvidencePolarity.CONTRADICTING, raw_signal=0.8))
        scorer.link(EvidenceLink("c1", "H:healthy_state", EvidencePolarity.CONTRADICTING))
        # Query for a different hypothesis — should return nothing
        contra = scorer.get_contradicting_for_hypothesis("H:runtime_failure")
        assert len(contra) == 0

    def test_weak_contradiction_filtered(self):
        scorer = EvidenceScorer()
        # strength < 0.05 threshold: signal=0.05 * reliability=0.85 = 0.0425 < 0.05
        scorer.add(Evidence("c1", "weak", source=EvidenceSource.TEST_PASS,
                            polarity=EvidencePolarity.CONTRADICTING, raw_signal=0.05))
        scorer.link(EvidenceLink("c1", "H:runtime_failure", EvidencePolarity.CONTRADICTING))
        contra = scorer.get_contradicting_for_hypothesis("H:runtime_failure")
        assert len(contra) == 0


# ── BUG-2: cross-hypothesis evidence isolation ────────────────────────────


class TestCrossHypothesisEvidenceIsolation:
    """Verify that H:untested_change does NOT receive TEST_FAILURE evidence."""

    def test_untested_change_has_no_test_failure_evidence(
        self, test_cfg, rich_context
    ):
        from intelligence.reasoning.reasoning_engine import ReasoningEngine
        eng = ReasoningEngine(cfg=test_cfg)
        result = eng.reason(context=rich_context)
        untested = next(
            (h for h in result.hypotheses if h.hypothesis_id == "H:untested_change"), None
        )
        if untested is None:
            pytest.skip("H:untested_change not generated for this context")
        # None of its evidence_ids should come from R002 (TEST_FAILURE)
        for eid in untested.evidence_ids:
            assert not eid.startswith("R002"), (
                f"TEST_FAILURE evidence '{eid}' incorrectly assigned to H:untested_change"
            )

    def test_runtime_failure_has_test_failure_evidence(
        self, test_cfg, rich_context
    ):
        from intelligence.reasoning.reasoning_engine import ReasoningEngine
        eng = ReasoningEngine(cfg=test_cfg)
        result = eng.reason(context=rich_context)
        rf = next(
            (h for h in result.hypotheses if h.hypothesis_id == "H:runtime_failure"), None
        )
        if rf is None:
            pytest.skip("H:runtime_failure not generated for this context")
        # Should have R002 evidence
        assert any(eid.startswith("R002") for eid in rf.evidence_ids)

    def test_shared_evidence_does_not_inflate_second_hypothesis(
        self, test_cfg
    ):
        """Single modification + single test failure: posterior comparison."""
        import uuid
        from intelligence.context.context_models import (
            EngineeringContext, FileContext, ProjectMetadata,
            RuntimeEventContext, ContextSource,
        )
        from intelligence.reasoning.reasoning_engine import ReasoningEngine

        ctx = EngineeringContext(
            context_id=str(uuid.uuid4()),
            project=ProjectMetadata(project_name="test"),
            files=[FileContext(path="/f.ts", relative_path="f.ts", language="typescript",
                               source=ContextSource.CALLER_PROVIDED)],
            runtime_events=[RuntimeEventContext(
                event_type="test_failure", message="fail",
                severity="error", source=ContextSource.CALLER_PROVIDED,
            )],
            modified_files=["/f.ts"],
            tests=[],  # no tests → R003 coverage_gap fires
        )
        eng = ReasoningEngine(cfg=test_cfg)
        result = eng.reason(context=ctx)

        rf = next((h for h in result.hypotheses if h.hypothesis_id == "H:runtime_failure"), None)
        ut = next((h for h in result.hypotheses if h.hypothesis_id == "H:untested_change"), None)

        if rf and ut:
            # H:runtime_failure has strong evidence (R001+R002), should rank higher
            assert rf.posterior >= ut.posterior, (
                f"H:runtime_failure ({rf.posterior:.3f}) should be >= "
                f"H:untested_change ({ut.posterior:.3f})"
            )
