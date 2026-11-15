"""Diagnostic Decision Engine — Part 7.

Converts diagnosis results into controlled engineering decisions.
Strict separation of: Diagnosis → Recommendation → Authorization → Execution.

SAFETY RULE: A high-confidence diagnosis does NOT automatically authorize
code modification. RECOMMEND_FIX always requires HUMAN_APPROVAL.
No automatic production code changes.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from intelligence.decision.decision_models import (
    DecisionAction,
    DecisionEvaluationReport,
    DecisionRisk,
    DecisionTrace,
    DiagnosticDecision,
    Permission,
)

logger = logging.getLogger(__name__)


class DecisionPolicy:
    """Configurable policy that maps diagnosis conditions to decisions.

    Policy rules are evaluated in priority order. The first matching rule
    produces the decision. All rules and their conditions are documented.
    """

    def __init__(
        self,
        min_confidence_for_fix: float = 0.80,
        min_evidence_for_action: int = 2,
        auto_run_tests_max_count: int = 10,
        require_human_for_fix: bool = True,
    ) -> None:
        self.min_confidence_for_fix = min_confidence_for_fix
        self.min_evidence_for_action = min_evidence_for_action
        self.auto_run_tests_max_count = auto_run_tests_max_count
        self.require_human_for_fix = require_human_for_fix


class PermissionValidator:
    """Validates that a proposed action has adequate authorization.

    Separation between diagnosis confidence and action authorization
    is non-negotiable. High confidence alone does not grant permission.
    """

    # Actions that require human approval regardless of confidence
    _ALWAYS_HUMAN: frozenset[DecisionAction] = frozenset({
        DecisionAction.RECOMMEND_FIX,
        DecisionAction.BLOCK_AUTOMATIC_ACTION,
    })

    # Actions allowed automatically
    _AUTO_ALLOWED: frozenset[DecisionAction] = frozenset({
        DecisionAction.CONTINUE_ANALYSIS,
        DecisionAction.REQUEST_MORE_EVIDENCE,
        DecisionAction.RUN_TARGETED_TESTS,
        DecisionAction.RUN_REGRESSION_TESTS,
        DecisionAction.INSPECT_DEPENDENCY,
    })

    def validate(
        self,
        action: DecisionAction,
        confidence: float,
        risk: DecisionRisk,
        policy: DecisionPolicy,
    ) -> tuple[bool, Permission, str]:
        """Return (is_permitted, required_permission, reason)."""
        if action in self._ALWAYS_HUMAN:
            return True, Permission.HUMAN_APPROVAL, (
                f"{action.value} always requires human approval (safety rule)"
            )

        if action in self._AUTO_ALLOWED:
            if risk == DecisionRisk.CRITICAL:
                return True, Permission.SYSTEM_ADMIN, (
                    f"Critical risk — system admin approval required"
                )
            if risk == DecisionRisk.HIGH:
                return True, Permission.HUMAN_APPROVAL, (
                    f"High risk action {action.value} requires human approval"
                )
            return True, Permission.AUTOMATIC, (
                f"{action.value} permitted automatically (confidence={confidence:.2f})"
            )

        return False, Permission.HUMAN_APPROVAL, f"Unknown action {action.value}"


class ActionPlanner:
    """Plans the sequence of actions based on diagnosis state."""

    def plan(
        self,
        diagnosis_status: str,
        confidence: float,
        evidence_count: int,
        top_hypothesis: Any | None,
        competing_hypotheses: int,
        test_plan: Any | None,
        risk_level: str,
        policy: DecisionPolicy,
    ) -> list[DiagnosticDecision]:
        """Return ordered list of recommended decisions."""
        decisions: list[DiagnosticDecision] = []
        now = datetime.now(UTC).isoformat()

        def _make(
            action: DecisionAction,
            reason: str,
            confidence: float = confidence,
            risk: DecisionRisk = DecisionRisk.MEDIUM,
            permission: Permission = Permission.AUTOMATIC,
            expected_outcome: str = "",
            preconditions: list[str] | None = None,
            alternatives: list[str] | None = None,
            evidence_ids: list[str] | None = None,
        ) -> DiagnosticDecision:
            return DiagnosticDecision(
                action=action,
                reason=reason,
                confidence=round(confidence, 3),
                risk=risk,
                required_permission=permission,
                expected_outcome=expected_outcome,
                preconditions=preconditions or [],
                alternatives_considered=alternatives or [],
                input_evidence_ids=evidence_ids or [],
                input_hypothesis_id=(
                    top_hypothesis.hypothesis_id
                    if top_hypothesis and hasattr(top_hypothesis, "hypothesis_id")
                    else ""
                ),
                created_at=now,
            )

        # Insufficient evidence → request more
        if evidence_count < policy.min_evidence_for_action:
            decisions.append(_make(
                DecisionAction.REQUEST_MORE_EVIDENCE,
                reason=(
                    f"Only {evidence_count} evidence items available "
                    f"(minimum {policy.min_evidence_for_action} required for action). "
                    "Collect more logs, run more tests, or inspect dependencies."
                ),
                expected_outcome="More evidence narrows the hypothesis space",
            ))
            return decisions

        # INCONCLUSIVE → continue analysis
        if diagnosis_status == "inconclusive":
            decisions.append(_make(
                DecisionAction.CONTINUE_ANALYSIS,
                reason=(
                    f"Diagnosis is INCONCLUSIVE (confidence={confidence:.2f}). "
                    "Competing hypotheses remain unresolved."
                ),
                expected_outcome="Additional analysis may disambiguate hypotheses",
            ))
            # Also run tests if available
            if test_plan and getattr(test_plan, "all_selected", []):
                n = len(test_plan.all_selected)
                if n <= policy.auto_run_tests_max_count:
                    decisions.append(_make(
                        DecisionAction.RUN_TARGETED_TESTS,
                        reason=(
                            f"{n} targeted tests available that cover changed entities. "
                            "Running them may resolve competing hypotheses."
                        ),
                        expected_outcome="Test results narrow hypothesis space",
                    ))
            return decisions

        # POSSIBLE / LIKELY → run targeted tests first
        if diagnosis_status in ("possible", "likely"):
            if competing_hypotheses > 1:
                decisions.append(_make(
                    DecisionAction.RUN_TARGETED_TESTS,
                    reason=(
                        f"Diagnosis is {diagnosis_status.upper()} "
                        f"(confidence={confidence:.2f}) with {competing_hypotheses} "
                        "competing hypotheses. Targeted tests can distinguish them."
                    ),
                    expected_outcome=(
                        "Failing test confirms primary hypothesis; "
                        "passing test strengthens alternatives"
                    ),
                ))
            if risk_level in ("high", "critical"):
                decisions.append(_make(
                    DecisionAction.REQUEST_HUMAN_REVIEW,
                    reason=(
                        f"Risk level is {risk_level} — human review required "
                        "before automated action."
                    ),
                    risk=DecisionRisk.HIGH,
                    permission=Permission.HUMAN_APPROVAL,
                    expected_outcome="Human verifies diagnosis and authorizes next step",
                ))
            # Fallback: if no other decision was produced, continue analysis
            if not decisions:
                decisions.append(_make(
                    DecisionAction.CONTINUE_ANALYSIS,
                    reason=(
                        f"Diagnosis is {diagnosis_status.upper()} "
                        f"(confidence={confidence:.2f}). No competing hypotheses "
                        f"and risk is {risk_level}. Monitor for changes."
                    ),
                    expected_outcome="Observation continues; confidence may increase with more evidence",
                ))
            return decisions

        # CONFIRMED → recommend fix (always requires human approval)
        if diagnosis_status == "confirmed":
            decisions.append(_make(
                DecisionAction.RUN_REGRESSION_TESTS,
                reason=(
                    "Root cause confirmed. Run regression suite to verify "
                    "the system is otherwise healthy before applying a fix."
                ),
                expected_outcome="Passing regression confirms safe fix window",
                preconditions=["Targeted tests must pass first"],
            ))
            if policy.require_human_for_fix:
                decisions.append(_make(
                    DecisionAction.RECOMMEND_FIX,
                    reason=(
                        f"Root cause confirmed (confidence={confidence:.2f}). "
                        "A fix can be proposed — requires explicit human authorization."
                    ),
                    risk=DecisionRisk.HIGH if risk_level in ("high", "critical") else DecisionRisk.MEDIUM,
                    permission=Permission.HUMAN_APPROVAL,
                    expected_outcome="Human reviews and applies fix in isolated environment",
                    preconditions=[
                        "Regression tests must pass",
                        "Fix scope must be validated",
                        "Rollback capability required",
                    ],
                ))
            return decisions

        # Fallback
        decisions.append(_make(
            DecisionAction.CONTINUE_ANALYSIS,
            reason=f"Diagnosis status '{diagnosis_status}' not recognized — continuing analysis",
        ))
        return decisions


class DiagnosticDecisionEngine:
    """Part 7 facade — converts full diagnosis inputs into decisions."""

    def __init__(self, policy: DecisionPolicy | None = None) -> None:
        self._policy = policy or DecisionPolicy()
        self._planner = ActionPlanner()
        self._validator = PermissionValidator()

    def decide(
        self,
        root_cause_report: Any,
        evidence_records: list[Any] | None = None,
        impact_report: Any | None = None,
        test_plan: Any | None = None,
        memory_records: list[dict[str, Any]] | None = None,
        system_state: dict[str, Any] | None = None,
    ) -> DecisionTrace:
        """Produce a full DecisionTrace from diagnosis inputs."""
        trace = DecisionTrace()
        trace.reasoning_steps.append("DiagnosticDecisionEngine: starting decision process")

        # Extract inputs
        status = getattr(root_cause_report, "status", None)
        status_str = status.value if hasattr(status, "value") else str(status)
        confidence = float(getattr(root_cause_report, "confidence", 0.0))
        top = getattr(root_cause_report, "top_hypothesis", None)
        all_hyp = getattr(root_cause_report, "all_hypotheses", [])
        competing = max(0, len(all_hyp) - 1)
        evidence_ids = getattr(root_cause_report, "supporting_evidence_ids", [])
        evidence_count = len(evidence_ids) + len(evidence_records or [])
        risk_level = getattr(
            getattr(impact_report, "risk_level", None) or
            type("_", (), {"value": "medium"})(),
            "value", "medium"
        )

        trace.input_summary = {
            "status": status_str,
            "confidence": confidence,
            "evidence_count": evidence_count,
            "competing_hypotheses": competing,
            "risk_level": risk_level,
        }

        trace.reasoning_steps.append(
            f"Status={status_str}, confidence={confidence:.2f}, "
            f"evidence={evidence_count}, competing={competing}, risk={risk_level}"
        )

        # Plan decisions
        decisions = self._planner.plan(
            diagnosis_status=status_str,
            confidence=confidence,
            evidence_count=evidence_count,
            top_hypothesis=top,
            competing_hypotheses=competing,
            test_plan=test_plan,
            risk_level=risk_level,
            policy=self._policy,
        )

        # Validate permissions and explain
        for dec in decisions:
            permitted, permission, reason = self._validator.validate(
                dec.action, dec.confidence, dec.risk, self._policy
            )
            dec.required_permission = permission
            trace.reasoning_steps.append(
                f"Decision: {dec.action.value} | risk={dec.risk.value} | "
                f"permission={permission.value} | {reason}"
            )
            trace.reasoning_steps.append(
                f"  Reason: {dec.reason[:200]}"
            )

        trace.decisions = decisions
        trace.final_action = decisions[0].action if decisions else None
        return trace

    def evaluate(
        self,
        actual_outcomes: list[dict[str, Any]],
    ) -> DecisionEvaluationReport:
        """Evaluate decision quality over a batch of outcomes."""
        report = DecisionEvaluationReport(total_decisions=len(actual_outcomes))
        total_confidence = 0.0

        for outcome in actual_outcomes:
            decision_correct = outcome.get("correct", False)
            if decision_correct:
                report.correct_decisions += 1
            else:
                report.incorrect_decisions += 1

            if outcome.get("human_override", False):
                report.human_overrides += 1
            if outcome.get("blocked", False):
                report.blocked_actions += 1
            if outcome.get("unnecessary_test", False):
                report.unnecessary_test_runs += 1
            total_confidence += outcome.get("confidence", 0.0)

        if report.total_decisions:
            report.avg_confidence = round(
                total_confidence / report.total_decisions, 3
            )

        if report.incorrect_decisions > 0:
            report.notes.append(
                f"{report.incorrect_decisions} incorrect decisions — "
                "review policy thresholds"
            )
        if report.human_overrides > report.total_decisions * 0.3:
            report.notes.append(
                "Human override rate >30% — policy may be too aggressive"
            )
        return report
