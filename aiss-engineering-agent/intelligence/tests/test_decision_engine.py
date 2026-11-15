"""Tests for Part 7 — Diagnostic Decision Engine."""

from __future__ import annotations

import pytest

from intelligence.decision.decision_engine import (
    ActionPlanner,
    DecisionPolicy,
    DiagnosticDecisionEngine,
    PermissionValidator,
)
from intelligence.decision.decision_models import (
    DecisionAction,
    DecisionRisk,
    Permission,
)
from intelligence.rootcause.rootcause_models import (
    DiagnosisStatus,
    RootCauseHypothesis,
    RootCauseReport,
)


def _make_report(
    status: DiagnosisStatus = DiagnosisStatus.INCONCLUSIVE,
    confidence: float = 0.5,
    n_hypotheses: int = 1,
    n_evidence: int = 2,
) -> RootCauseReport:
    hyps = [
        RootCauseHypothesis(description=f"H{i}", posterior=confidence - i * 0.05)
        for i in range(n_hypotheses)
    ]
    return RootCauseReport(
        status=status,
        confidence=confidence,
        top_hypothesis=hyps[0] if hyps else None,
        all_hypotheses=hyps,
        supporting_evidence_ids=[f"ev{i}" for i in range(n_evidence)],
    )


class TestPermissionValidator:
    def test_recommend_fix_requires_human_approval(self):
        validator = PermissionValidator()
        _, perm, _ = validator.validate(
            DecisionAction.RECOMMEND_FIX, 0.95, DecisionRisk.LOW,
            DecisionPolicy()
        )
        assert perm == Permission.HUMAN_APPROVAL

    def test_run_tests_automatic_at_low_risk(self):
        validator = PermissionValidator()
        _, perm, _ = validator.validate(
            DecisionAction.RUN_TARGETED_TESTS, 0.70, DecisionRisk.LOW,
            DecisionPolicy()
        )
        assert perm == Permission.AUTOMATIC

    def test_high_risk_test_run_requires_human(self):
        validator = PermissionValidator()
        _, perm, _ = validator.validate(
            DecisionAction.RUN_TARGETED_TESTS, 0.70, DecisionRisk.HIGH,
            DecisionPolicy()
        )
        assert perm == Permission.HUMAN_APPROVAL

    def test_block_action_always_human(self):
        validator = PermissionValidator()
        _, perm, _ = validator.validate(
            DecisionAction.BLOCK_AUTOMATIC_ACTION, 1.0, DecisionRisk.NEGLIGIBLE,
            DecisionPolicy()
        )
        assert perm == Permission.HUMAN_APPROVAL


class TestActionPlanner:
    def test_insufficient_evidence_requests_more(self):
        policy = DecisionPolicy(min_evidence_for_action=5)
        decisions = ActionPlanner().plan(
            diagnosis_status="inconclusive",
            confidence=0.5,
            evidence_count=1,   # below threshold
            top_hypothesis=None,
            competing_hypotheses=0,
            test_plan=None,
            risk_level="low",
            policy=policy,
        )
        assert decisions[0].action == DecisionAction.REQUEST_MORE_EVIDENCE

    def test_inconclusive_continues_analysis(self):
        policy = DecisionPolicy(min_evidence_for_action=1)
        decisions = ActionPlanner().plan(
            diagnosis_status="inconclusive",
            confidence=0.4,
            evidence_count=3,
            top_hypothesis=None,
            competing_hypotheses=2,
            test_plan=None,
            risk_level="low",
            policy=policy,
        )
        actions = [d.action for d in decisions]
        assert DecisionAction.CONTINUE_ANALYSIS in actions

    def test_possible_runs_targeted_tests(self):
        policy = DecisionPolicy(min_evidence_for_action=1)
        decisions = ActionPlanner().plan(
            diagnosis_status="possible",
            confidence=0.55,
            evidence_count=3,
            top_hypothesis=None,
            competing_hypotheses=2,
            test_plan=None,
            risk_level="low",
            policy=policy,
        )
        actions = [d.action for d in decisions]
        assert DecisionAction.RUN_TARGETED_TESTS in actions

    def test_confirmed_recommends_fix_with_human_approval(self):
        policy = DecisionPolicy(min_evidence_for_action=1, require_human_for_fix=True)
        decisions = ActionPlanner().plan(
            diagnosis_status="confirmed",
            confidence=0.90,
            evidence_count=5,
            top_hypothesis=None,
            competing_hypotheses=0,
            test_plan=None,
            risk_level="low",
            policy=policy,
        )
        fix_decisions = [d for d in decisions if d.action == DecisionAction.RECOMMEND_FIX]
        assert len(fix_decisions) >= 1
        assert all(d.required_permission == Permission.HUMAN_APPROVAL
                   for d in fix_decisions)

    def test_high_risk_possible_requests_human_review(self):
        policy = DecisionPolicy(min_evidence_for_action=1)
        decisions = ActionPlanner().plan(
            diagnosis_status="possible",
            confidence=0.55,
            evidence_count=3,
            top_hypothesis=None,
            competing_hypotheses=1,
            test_plan=None,
            risk_level="high",
            policy=policy,
        )
        actions = [d.action for d in decisions]
        assert DecisionAction.REQUEST_HUMAN_REVIEW in actions

    def test_all_decisions_have_reason(self):
        policy = DecisionPolicy(min_evidence_for_action=1)
        decisions = ActionPlanner().plan(
            diagnosis_status="possible",
            confidence=0.6,
            evidence_count=3,
            top_hypothesis=None,
            competing_hypotheses=1,
            test_plan=None,
            risk_level="medium",
            policy=policy,
        )
        assert all(d.reason != "" for d in decisions)


class TestDiagnosticDecisionEngine:
    def test_inconclusive_produces_continue_action(self):
        report = _make_report(DiagnosisStatus.INCONCLUSIVE, confidence=0.4)
        engine = DiagnosticDecisionEngine()
        trace = engine.decide(report)
        assert trace.final_action is not None
        assert trace.final_action in (
            DecisionAction.CONTINUE_ANALYSIS,
            DecisionAction.REQUEST_MORE_EVIDENCE,
        )

    def test_confirmed_produces_fix_recommendation(self):
        report = _make_report(DiagnosisStatus.CONFIRMED, confidence=0.92, n_evidence=5)
        engine = DiagnosticDecisionEngine()
        trace = engine.decide(report)
        actions = [d.action for d in trace.decisions]
        assert DecisionAction.RECOMMEND_FIX in actions or DecisionAction.RUN_REGRESSION_TESTS in actions

    def test_decision_trace_has_reasoning_steps(self):
        report = _make_report(DiagnosisStatus.POSSIBLE, confidence=0.60)
        trace = DiagnosticDecisionEngine().decide(report)
        assert len(trace.reasoning_steps) >= 2

    def test_decision_trace_has_input_summary(self):
        report = _make_report(DiagnosisStatus.LIKELY, confidence=0.72)
        trace = DiagnosticDecisionEngine().decide(report)
        assert "status" in trace.input_summary
        assert "confidence" in trace.input_summary

    def test_no_automatic_code_change_without_human(self):
        """RECOMMEND_FIX must always require human approval — never automatic."""
        report = _make_report(DiagnosisStatus.CONFIRMED, confidence=0.99, n_evidence=10)
        engine = DiagnosticDecisionEngine(policy=DecisionPolicy(require_human_for_fix=True))
        trace = engine.decide(report)
        for d in trace.decisions:
            if d.action == DecisionAction.RECOMMEND_FIX:
                assert d.required_permission != Permission.AUTOMATIC, (
                    "RECOMMEND_FIX must never be AUTOMATIC — safety rule violated"
                )

    def test_decision_evaluation_report(self):
        outcomes = [
            {"correct": True, "confidence": 0.8},
            {"correct": False, "confidence": 0.6, "human_override": True},
            {"correct": True, "confidence": 0.9},
        ]
        report = DiagnosticDecisionEngine().evaluate(outcomes)
        assert report.total_decisions == 3
        assert report.correct_decisions == 2
        assert report.human_overrides == 1
        assert 0.0 <= report.avg_confidence <= 1.0
