"""Module 3 — AI Repair Planner (main engine).

Receives a confirmed/candidate root cause from Module 1/2 and produces
a structured RepairPlan with one or more ranked strategies.

No code is modified here.  This module only *understands* the problem
and *proposes* what should change.  Actual patch generation is Module 5.

Intelligence implemented here (no LLM required):
- Context collection from code intelligence snapshot
- Multi-strategy generation based on root cause category
- Risk scoring across 7 weighted factors
- Strategy ranking (smallest safe change preferred)
- Uncertainty detection and escalation
- Dependency-aware affected-entity expansion
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

from repair.repair_models import (
    AffectedEntity,
    RepairPlan,
    RepairRiskLevel,
    RepairStatus,
    RepairStrategy,
    RepairStrategyType,
)

logger = logging.getLogger(__name__)

# Risk factor weights (must sum to 1.0)
_RISK_WEIGHTS = {
    "root_cause_confidence":   0.20,  # low confidence → higher risk
    "affected_component_count": 0.15,
    "dependency_criticality":  0.15,
    "security_sensitivity":    0.20,
    "patch_complexity":        0.15,
    "test_coverage":           0.10,
    "reversibility":           0.05,
}

# Root cause categories that map to strategy types
_CATEGORY_STRATEGY_MAP: dict[str, list[RepairStrategyType]] = {
    "exception":           [RepairStrategyType.EXCEPTION_HANDLING, RepairStrategyType.BUG_FIX],
    "unhandled_error":     [RepairStrategyType.EXCEPTION_HANDLING, RepairStrategyType.BUG_FIX],
    "test_failure":        [RepairStrategyType.BUG_FIX, RepairStrategyType.MISSING_VALIDATION],
    "type_error":          [RepairStrategyType.TYPE_FIX, RepairStrategyType.BUG_FIX],
    "attribute_error":     [RepairStrategyType.BUG_FIX, RepairStrategyType.MISSING_VALIDATION],
    "import_error":        [RepairStrategyType.DEPENDENCY_CORRECTION],
    "module_not_found":    [RepairStrategyType.DEPENDENCY_CORRECTION],
    "value_error":         [RepairStrategyType.MISSING_VALIDATION, RepairStrategyType.BUG_FIX],
    "key_error":           [RepairStrategyType.MISSING_VALIDATION, RepairStrategyType.BUG_FIX],
    "db_connection":       [RepairStrategyType.CONFIGURATION_FIX],
    "api_failure":         [RepairStrategyType.API_COMPATIBILITY, RepairStrategyType.BUG_FIX],
    "coverage_gap":        [RepairStrategyType.BUG_FIX],
    "default":             [RepairStrategyType.BUG_FIX],
}

# Security-sensitive path patterns
_SECURITY_PATHS = frozenset({
    "auth", "authn", "authz", "login", "token", "secret", "password",
    "credential", "jwt", "oauth", "permission", "policy", "encrypt",
    "decrypt", "hash", "salt", "migration", "schema",
})


class RepairContextCollector:
    """Collects the full engineering context needed before planning a repair."""

    def collect(
        self,
        root_cause_report: Any,
        evidence_records: list[Any],
        code_snapshot: Any | None,
        dependency_graph: Any | None,
        memory_records: list[Any],
    ) -> dict[str, Any]:
        """Gather everything the planner needs about the problem."""
        ctx: dict[str, Any] = {
            "root_cause_id": "",
            "root_cause_description": "",
            "root_cause_confidence": 0.0,
            "root_cause_category": "default",
            "affected_files": [],
            "affected_functions": [],
            "error_type": "",
            "error_message": "",
            "traceback": "",
            "test_failures": [],
            "changed_files": [],
            "dependency_edges": [],
            "historical_repairs": [],
            "evidence_ids": [],
            "evidence_summary": "",
            "security_sensitive": False,
            "test_coverage_ratio": 0.5,
        }

        # Extract from root cause report
        if root_cause_report:
            top = getattr(root_cause_report, "top_hypothesis", None)
            if top:
                ctx["root_cause_id"] = getattr(top, "hypothesis_id", str(uuid.uuid4())[:8])
                ctx["root_cause_description"] = getattr(top, "description", "")
                ctx["root_cause_confidence"] = getattr(root_cause_report, "confidence", 0.0)

                # Determine category from description / error type
                desc_lower = ctx["root_cause_description"].lower()
                for cat in _CATEGORY_STRATEGY_MAP:
                    if cat in desc_lower:
                        ctx["root_cause_category"] = cat
                        break

                # Extract affected files from hypothesis
                for eid in getattr(top, "evidence_ids", []):
                    ctx["evidence_ids"].append(eid)

        # Extract from evidence
        for ev in evidence_records:
            sf = getattr(ev, "source_file", "") or ""
            if sf and sf not in ctx["affected_files"]:
                ctx["affected_files"].append(sf)
            et = getattr(ev, "normalized_payload", {})
            if isinstance(et, dict):
                if et.get("error_type") and not ctx["error_type"]:
                    ctx["error_type"] = et["error_type"]
                if et.get("error_message") and not ctx["error_message"]:
                    ctx["error_message"] = et["error_message"]
                if et.get("traceback") and not ctx["traceback"]:
                    ctx["traceback"] = et["traceback"]
                if et.get("test_id"):
                    ctx["test_failures"].append(et["test_id"])

        # Security sensitivity check
        for f in ctx["affected_files"]:
            f_lower = f.lower()
            if any(sp in f_lower for sp in _SECURITY_PATHS):
                ctx["security_sensitive"] = True
                break

        # Historical repairs from memory
        for rec in memory_records:
            fix = getattr(rec, "fix_description", "") or ""
            outcome = getattr(rec, "fix_succeeded", None)
            if fix:
                ctx["historical_repairs"].append({"fix": fix, "succeeded": outcome})

        ctx["evidence_summary"] = (
            f"{len(evidence_records)} evidence records; "
            f"error_type={ctx['error_type'] or 'unknown'}; "
            f"affected_files={len(ctx['affected_files'])}"
        )

        return ctx


class RiskScorer:
    """Scores repair risk across 7 weighted factors → RepairRiskLevel."""

    def score(
        self,
        strategy: RepairStrategy,
        context: dict[str, Any],
        dependency_count: int = 0,
    ) -> tuple[float, dict[str, float]]:
        """Return (risk_score 0-1, factors dict)."""
        factors: dict[str, float] = {}

        # 1. Root cause confidence (low confidence → risky)
        rc_conf = context.get("root_cause_confidence", 0.0)
        factors["root_cause_confidence"] = max(0.0, 1.0 - rc_conf)

        # 2. Number of affected components
        n_files = len(strategy.affected_files) or len(context.get("affected_files", []))
        factors["affected_component_count"] = min(1.0, n_files / 10.0)

        # 3. Dependency criticality
        factors["dependency_criticality"] = min(1.0, dependency_count / 20.0)

        # 4. Security sensitivity
        factors["security_sensitivity"] = 1.0 if context.get("security_sensitive") else 0.0

        # 5. Patch complexity (estimated lines changed)
        lines = strategy.estimated_lines_changed or 10
        factors["patch_complexity"] = min(1.0, lines / 200.0)

        # 6. Test coverage (low coverage → higher risk)
        coverage = context.get("test_coverage_ratio", 0.5)
        factors["test_coverage"] = max(0.0, 1.0 - coverage)

        # 7. Reversibility
        factors["reversibility"] = 0.0 if strategy.is_reversible else 1.0

        # Weighted sum
        score = sum(
            _RISK_WEIGHTS[k] * factors.get(k, 0.0)
            for k in _RISK_WEIGHTS
        )
        return round(min(1.0, score), 4), factors

    @staticmethod
    def level_from_score(score: float) -> RepairRiskLevel:
        if score < 0.15:
            return RepairRiskLevel.NEGLIGIBLE
        if score < 0.30:
            return RepairRiskLevel.LOW
        if score < 0.55:
            return RepairRiskLevel.MEDIUM
        if score < 0.75:
            return RepairRiskLevel.HIGH
        return RepairRiskLevel.CRITICAL


class StrategyGenerator:
    """Generates concrete RepairStrategy objects from context."""

    def generate(self, context: dict[str, Any]) -> list[RepairStrategy]:
        category = context.get("root_cause_category", "default")
        strategy_types = _CATEGORY_STRATEGY_MAP.get(category, _CATEGORY_STRATEGY_MAP["default"])
        affected_files = context.get("affected_files", [])
        error_type = context.get("error_type", "")
        error_msg = context.get("error_message", "")

        strategies: list[RepairStrategy] = []

        for stype in strategy_types[:3]:  # max 3 candidates
            s = self._make_strategy(stype, error_type, error_msg, affected_files, context)
            strategies.append(s)

        # Always add a minimal "investigate further" strategy if confidence is low
        if context.get("root_cause_confidence", 0.5) < 0.4:
            strategies.append(RepairStrategy(
                strategy_type=RepairStrategyType.UNKNOWN,
                title="Request further investigation",
                description="Root cause confidence is below 0.40. Collect more evidence before attempting repair.",
                rationale="Insufficient evidence to plan a safe repair. Risk of incorrect fix is high.",
                affected_files=[],
                expected_outcome="Improved diagnosis confidence",
                risk_level=RepairRiskLevel.LOW,
                risk_score=0.1,
                confidence=0.9,
                is_reversible=True,
            ))

        return strategies

    def _make_strategy(
        self,
        stype: RepairStrategyType,
        error_type: str,
        error_msg: str,
        affected_files: list[str],
        context: dict[str, Any],
    ) -> RepairStrategy:
        base = RepairStrategy(
            strategy_type=stype,
            affected_files=affected_files[:5],
            affected_entities=[
                AffectedEntity(file_path=f, entity_type="file", name=Path(f).name)
                for f in affected_files[:5]
            ],
            is_reversible=True,
        )

        rc_desc = context.get("root_cause_description", "")
        historical = context.get("historical_repairs", [])
        hist_note = ""
        if historical:
            prev = historical[0]
            hist_note = f" Historical fix: '{prev['fix'][:80]}' (succeeded={prev['succeeded']})."

        if stype == RepairStrategyType.BUG_FIX:
            base.title = f"Fix {error_type or 'bug'} in affected files"
            base.description = f"Correct the logic causing: {error_msg[:120] or rc_desc[:120]}"
            base.rationale = f"Direct fix for the identified root cause.{hist_note}"
            base.expected_outcome = "Error no longer occurs; affected tests pass"
            base.rollback_approach = "Git revert of changed files"
            base.estimated_lines_changed = 15
            base.confidence = context.get("root_cause_confidence", 0.5)

        elif stype == RepairStrategyType.EXCEPTION_HANDLING:
            base.title = "Add exception handling around failing code"
            base.description = f"Wrap the section raising {error_type or 'exception'} with try/except and appropriate recovery"
            base.rationale = "Prevents cascading failures while the root cause is investigated"
            base.expected_outcome = "Exception is caught and handled gracefully"
            base.potential_side_effects = ["May mask underlying bugs if recovery logic is incorrect"]
            base.rollback_approach = "Remove added try/except block"
            base.estimated_lines_changed = 8
            base.confidence = 0.70

        elif stype == RepairStrategyType.MISSING_VALIDATION:
            base.title = "Add input validation before failing operation"
            base.description = f"Validate inputs that lead to {error_type or 'error'} before the operation executes"
            base.rationale = "Prevents invalid data from reaching the failing code path"
            base.expected_outcome = "Invalid inputs rejected early with a clear error"
            base.rollback_approach = "Remove validation code"
            base.estimated_lines_changed = 12
            base.confidence = 0.65

        elif stype == RepairStrategyType.TYPE_FIX:
            base.title = f"Correct type mismatch causing {error_type or 'TypeError'}"
            base.description = "Add type conversion or fix incorrect type annotation"
            base.rationale = "Type errors indicate a contract mismatch between caller and callee"
            base.expected_outcome = "Correct types used throughout; TypeError eliminated"
            base.rollback_approach = "Revert type annotation/conversion changes"
            base.estimated_lines_changed = 5
            base.confidence = 0.75

        elif stype == RepairStrategyType.DEPENDENCY_CORRECTION:
            base.title = f"Fix missing or incorrect dependency ({error_type or 'ImportError'})"
            base.description = "Install missing package or correct import path"
            base.rationale = "Module cannot load because a required dependency is unavailable"
            base.expected_outcome = "Import succeeds; dependent code runs"
            base.rollback_approach = "Revert requirements file and re-install"
            base.estimated_lines_changed = 3
            base.requires_restart = True
            base.confidence = 0.80

        elif stype == RepairStrategyType.CONFIGURATION_FIX:
            base.title = "Fix configuration causing connection failure"
            base.description = "Correct host, port, or credentials in configuration"
            base.rationale = "Connection refused errors typically indicate misconfiguration"
            base.expected_outcome = "Service connects successfully"
            base.rollback_approach = "Restore previous configuration values"
            base.estimated_lines_changed = 4
            base.confidence = 0.70

        elif stype == RepairStrategyType.API_COMPATIBILITY:
            base.title = "Fix API compatibility issue"
            base.description = "Update request format or response handling to match current API contract"
            base.rationale = "API mismatch causes request failures"
            base.expected_outcome = "API calls return expected responses"
            base.rollback_approach = "Revert API client changes"
            base.estimated_lines_changed = 20
            base.confidence = 0.60

        else:
            base.title = "Generic repair"
            base.description = rc_desc[:200] or "Apply targeted fix for identified root cause"
            base.rationale = "Best available strategy given available evidence"
            base.expected_outcome = "Identified issue resolved"
            base.rollback_approach = "Git revert"
            base.estimated_lines_changed = 10
            base.confidence = 0.40

        # Required tests: all test files related to affected files
        base.required_tests = context.get("test_failures", [])[:5]

        return base


class RepairPlanner:
    """Module 3 main engine.

    Usage:
        planner = RepairPlanner()
        plan = planner.plan(
            root_cause_report=rc_report,
            evidence_records=evidence,
            incident_id="inc-001",
        )
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from repair.repair_store import RepairStore
        self._store = RepairStore(db_path=db_path)
        self._collector = RepairContextCollector()
        self._generator = StrategyGenerator()
        self._scorer = RiskScorer()

    def plan(
        self,
        root_cause_report: Any,
        evidence_records: list[Any] | None = None,
        code_snapshot: Any | None = None,
        dependency_graph: Any | None = None,
        memory_records: list[Any] | None = None,
        incident_id: str = "",
    ) -> RepairPlan:
        """Generate a RepairPlan from a root cause report.

        Returns a plan even when inputs are sparse — but sets
        uncertainty_flags and may recommend further investigation.
        """
        evidence_records = evidence_records or []
        memory_records = memory_records or []

        # 1. Collect context
        ctx = self._collector.collect(
            root_cause_report=root_cause_report,
            evidence_records=evidence_records,
            code_snapshot=code_snapshot,
            dependency_graph=dependency_graph,
            memory_records=memory_records,
        )
        ctx["incident_id"] = incident_id

        # 2. Guard: if evidence is empty and confidence < 0.2, don't fabricate a plan
        if not evidence_records and ctx["root_cause_confidence"] < 0.2:
            return self._insufficient_evidence_plan(ctx, incident_id)

        # 3. Generate strategies
        strategies = self._generator.generate(ctx)

        # 4. Score risk for each strategy
        dep_count = len(ctx.get("dependency_edges", []))
        for s in strategies:
            score, factors = self._scorer.score(s, ctx, dep_count)
            s.risk_score = score
            s.risk_factors = factors
            s.risk_level = RiskScorer.level_from_score(score)

        # 5. Rank strategies: prefer smallest change with highest confidence,
        #    never rank a low-confidence strategy above a safer option
        strategies.sort(key=lambda s: (s.risk_score, -s.confidence))

        # 6. Select recommended strategy
        recommended = strategies[0] if strategies else None

        # 7. Overall risk = max of recommended strategy + security penalty
        overall_score = recommended.risk_score if recommended else 0.9
        if ctx.get("security_sensitive"):
            overall_score = min(1.0, overall_score + 0.2)

        # 8. Determine approval requirement
        overall_level = RiskScorer.level_from_score(overall_score)
        requires_approval = overall_level.value in ("medium", "high", "critical") or ctx.get("security_sensitive", False)
        approval_reason = self._approval_reason(overall_level, ctx)

        # 9. Uncertainty flags
        flags: list[str] = []
        if ctx["root_cause_confidence"] < 0.5:
            flags.append(f"low_confidence:{ctx['root_cause_confidence']:.2f}")
        if not ctx["affected_files"]:
            flags.append("no_affected_files_identified")
        if ctx.get("security_sensitive"):
            flags.append("security_sensitive_path")
        if not evidence_records:
            flags.append("no_evidence_records")

        plan = RepairPlan(
            incident_id=incident_id or ctx.get("incident_id", ""),
            root_cause_id=ctx["root_cause_id"],
            root_cause_description=ctx["root_cause_description"],
            root_cause_confidence=ctx["root_cause_confidence"],
            evidence_ids=ctx["evidence_ids"],
            evidence_summary=ctx["evidence_summary"],
            strategies=strategies,
            recommended_strategy_id=recommended.strategy_id if recommended else "",
            affected_files=ctx["affected_files"],
            affected_components=ctx["affected_files"],
            overall_risk_level=overall_level,
            overall_risk_score=overall_score,
            requires_approval=requires_approval,
            approval_reason=approval_reason,
            required_tests=ctx.get("test_failures", []),
            regression_test_scope="affected" if overall_level.value in ("negligible", "low") else "full",
            status=RepairStatus.PLANNED,
            uncertainty_flags=flags,
        )

        self._store.save_plan(plan)
        logger.info(
            "RepairPlan created: plan_id=%s incident=%s risk=%s strategies=%d flags=%s",
            plan.plan_id, incident_id, overall_level.value, len(strategies), flags,
        )
        return plan

    def _insufficient_evidence_plan(self, ctx: dict[str, Any], incident_id: str) -> RepairPlan:
        """Return a plan that requests more investigation rather than inventing a repair."""
        strategy = RepairStrategy(
            strategy_type=RepairStrategyType.UNKNOWN,
            title="Collect additional evidence before planning repair",
            description="Evidence is insufficient to safely plan a repair. Collect more runtime observations and test results.",
            rationale="Attempting a repair without sufficient evidence risks introducing new problems.",
            risk_level=RepairRiskLevel.LOW,
            risk_score=0.1,
            confidence=0.95,
            is_reversible=True,
        )
        plan = RepairPlan(
            incident_id=incident_id,
            root_cause_id=ctx.get("root_cause_id", ""),
            root_cause_description=ctx.get("root_cause_description", ""),
            root_cause_confidence=ctx.get("root_cause_confidence", 0.0),
            strategies=[strategy],
            recommended_strategy_id=strategy.strategy_id,
            overall_risk_level=RepairRiskLevel.LOW,
            overall_risk_score=0.1,
            requires_approval=False,
            approval_reason="Requesting further investigation, no code changes proposed",
            status=RepairStatus.INVESTIGATING,
            uncertainty_flags=["insufficient_evidence", "confidence_too_low"],
        )
        self._store.save_plan(plan)
        return plan

    @staticmethod
    def _approval_reason(level: RepairRiskLevel, ctx: dict[str, Any]) -> str:
        reasons: list[str] = []
        if level.value in ("high", "critical"):
            reasons.append(f"risk level is {level.value}")
        if ctx.get("security_sensitive"):
            reasons.append("affects security-sensitive paths")
        if ctx.get("root_cause_confidence", 1.0) < 0.5:
            reasons.append(f"root cause confidence only {ctx['root_cause_confidence']:.0%}")
        return "; ".join(reasons) if reasons else "standard approval required"

    def save_plan(self, plan: RepairPlan) -> None:
        self._store.save_plan(plan)

    def get_plan(self, plan_id: str) -> RepairPlan | None:
        return self._store.get_plan(plan_id)

    def get_plans_for_incident(self, incident_id: str) -> list[RepairPlan]:
        return self._store.get_plans_for_incident(incident_id)

    def close(self) -> None:
        self._store.close()
