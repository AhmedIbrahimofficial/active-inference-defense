"""AI repair engine — delegates to the real RepairPlanner and PatchGeneratorEngine.

This module is the high-level autonomous-repair facade used by callers that
want a single-call interface.  It delegates to the actual Module 3 (RepairPlanner)
and Module 5 (PatchGeneratorEngine) implementations.

Guarantees:
- Never silently swallows exceptions — all errors are logged and re-raised or
  returned as structured failure results.
- Never returns an apparently-successful empty patch.
- Returns structured results with repair lifecycle status, affected files,
  patch contents, validation status, and actionable error details.
- Resource cleanup via close() or context-manager usage.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class RepairLifecycleStatus(str, Enum):
    """Discrete states for the repair lifecycle."""
    DIAGNOSED = "diagnosed"
    PATCH_GENERATED = "patch_generated"
    PATCH_VALIDATED = "patch_validated"
    APPROVAL_REQUIRED = "approval_required"
    APPLIED = "applied"
    VERIFIED = "verified"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"


@dataclass
class RepairResult:
    """Structured result from AIRepairEngine.generate_plan_and_patch()."""

    status: RepairLifecycleStatus = RepairLifecycleStatus.FAILED
    plan_id: str = ""
    patch_id: str = ""
    affected_files: list[str] = field(default_factory=list)
    patch_contents: list[dict[str, Any]] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)
    requires_approval: bool = False
    approval_reason: str = ""
    risk_level: str = ""
    description: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def is_empty_patch(self) -> bool:
        """True if patch was generated but contains no actual file changes."""
        return self.status == RepairLifecycleStatus.PATCH_GENERATED and not self.patch_contents

    @property
    def success(self) -> bool:
        return self.status in (
            RepairLifecycleStatus.PATCH_VALIDATED,
            RepairLifecycleStatus.APPROVAL_REQUIRED,
            RepairLifecycleStatus.APPLIED,
            RepairLifecycleStatus.VERIFIED,
        )


# Lightweight backward-compat wrapper (pre-existing public API)
class RepairPlan:
    """A planned repair action (lightweight wrapper for backward compatibility)."""

    def __init__(
        self,
        target_file: str,
        description: str,
        patch: str,
        risk_level: str,
        estimated_impact: list[str],
    ) -> None:
        self.target_file = target_file
        self.description = description
        self.patch = patch
        self.risk_level = risk_level
        self.estimated_impact = estimated_impact


class AIRepairEngine:
    """High-level repair facade — plan + patch generation in one call.

    Delegates to RepairPlanner (Module 3) and PatchGeneratorEngine (Module 5).
    Inspect their real APIs before integrating.

    Usage::

        engine = AIRepairEngine()
        try:
            result = engine.generate_plan_and_patch(diagnosis_result)
        finally:
            engine.close()

    Or as a context manager::

        with AIRepairEngine() as engine:
            result = engine.generate_plan_and_patch(diagnosis_result)
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from repair.repair_planner import RepairPlanner
        from repair.patch_generator_engine import PatchGeneratorEngine

        self._planner = RepairPlanner(db_path=db_path)
        self._generator = PatchGeneratorEngine(db_path=db_path)
        logger.debug("AIRepairEngine initialised (planner + generator ready)")

    # ── Context manager support ────────────────────────────────────────

    def __enter__(self) -> "AIRepairEngine":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        """Release all held resources."""
        exc_msgs: list[str] = []
        for name, resource in (("planner", self._planner), ("generator", self._generator)):
            try:
                resource.close()
            except Exception as exc:
                exc_msgs.append(f"{name}: {exc}")
                logger.warning("AIRepairEngine.close: %s cleanup failed: %s", name, exc)
        if exc_msgs:
            logger.error("AIRepairEngine.close: errors during cleanup: %s", "; ".join(exc_msgs))

    # ── Proxy helpers ──────────────────────────────────────────────────

    @staticmethod
    def _make_rc_proxy(root_cause: dict[str, Any]) -> Any:
        """Build a duck-typed root-cause object from a plain dict."""

        class _Hyp:
            def __init__(self, d: dict) -> None:
                self.hypothesis_id = str(d.get("top_hypothesis", ""))[:40]
                self.description = str(d.get("top_hypothesis", ""))
                self.evidence_ids: list[str] = []

        class _RCProxy:
            def __init__(self, d: dict) -> None:
                self.confidence: float = float(d.get("confidence", 0.0))
                top = d.get("top_hypothesis")
                self.top_hypothesis: _Hyp | None = _Hyp(d) if top else None

        return _RCProxy(root_cause)

    @staticmethod
    def _make_evidence_proxies(evidence: list[Any]) -> list[Any]:
        """Build duck-typed evidence objects from a list of plain dicts."""

        class _EvProxy:
            def __init__(self, d: Any) -> None:
                if isinstance(d, dict):
                    self.source_file: str = d.get("related_file", "")
                    self.normalized_payload: dict = d
                else:
                    # Accept objects that already have the right attributes
                    self.source_file = getattr(d, "source_file", "")
                    self.normalized_payload = getattr(d, "normalized_payload", {})

        return [_EvProxy(e) for e in evidence[:20]]

    # ── Main entry point ───────────────────────────────────────────────

    def generate_plan_and_patch(
        self,
        diagnosis_result: dict[str, Any],
        incident_id: str = "",
        error_type: str = "",
        error_message: str = "",
        related_function: str = "",
    ) -> RepairResult:
        """Generate a RepairPlan and attempt patch generation.

        Args:
            diagnosis_result: Dict from IntelligencePipeline or equivalent.
                Expected keys: "root_cause" (dict), "evidence" (list).
            incident_id: Optional incident ID for correlation.
            error_type: Optional explicit error class (e.g. "TypeError").
            error_message: Optional error message text.
            related_function: Optional function name that raised the error.

        Returns:
            RepairResult with full lifecycle status and structured details.

        Raises:
            Nothing — all exceptions are caught and recorded in result.errors.
            Structured failures are always returned, never swallowed.
        """
        result = RepairResult()

        if not isinstance(diagnosis_result, dict):
            msg = f"diagnosis_result must be a dict, got {type(diagnosis_result).__name__}"
            logger.error("AIRepairEngine.generate_plan_and_patch: %s", msg)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        root_cause = diagnosis_result.get("root_cause", {})
        evidence = diagnosis_result.get("evidence", [])

        if not isinstance(root_cause, dict):
            root_cause = {}
        if not isinstance(evidence, list):
            evidence = []

        # ── Stage 1: Plan ──────────────────────────────────────────
        result.status = RepairLifecycleStatus.DIAGNOSED
        try:
            rc_proxy = self._make_rc_proxy(root_cause)
            ev_proxies = self._make_evidence_proxies(evidence)

            plan = self._planner.plan(
                root_cause_report=rc_proxy,
                evidence_records=ev_proxies,
                incident_id=incident_id,
            )
        except Exception as exc:
            msg = f"RepairPlanner.plan raised: {exc}"
            logger.error("AIRepairEngine: planning failed for incident=%s: %s", incident_id, exc, exc_info=True)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        result.plan_id = plan.plan_id
        result.risk_level = plan.overall_risk_level.value
        result.requires_approval = plan.requires_approval
        result.approval_reason = plan.approval_reason
        result.affected_files = list(plan.affected_files)
        result.description = plan.root_cause_description

        strategy = plan.recommended_strategy()
        if not strategy or not strategy.affected_files:
            msg = "No actionable strategy or no affected files in plan — no patch generated"
            logger.info("AIRepairEngine: %s (plan=%s)", msg, plan.plan_id)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        if plan.requires_approval:
            # Return early with APPROVAL_REQUIRED — do not generate a patch
            # until approval is granted.
            result.status = RepairLifecycleStatus.APPROVAL_REQUIRED
            return result

        # ── Stage 2: Patch generation ──────────────────────────────
        try:
            patch = self._generator.generate(
                plan,
                error_type=error_type,
                error_message=error_message,
                related_function=related_function,
            )
        except Exception as exc:
            msg = f"PatchGeneratorEngine.generate raised: {exc}"
            logger.error("AIRepairEngine: patch generation failed for plan=%s: %s", plan.plan_id, exc, exc_info=True)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        result.patch_id = patch.patch_id
        result.validation_errors = list(patch.validation_errors)
        result.patch_contents = [
            {
                "file_path": fp.file_path,
                "unified_diff": fp.unified_diff,
                "original_hash": fp.original_hash,
                "patched_hash": fp.patched_hash,
                "lines_added": fp.lines_added,
                "lines_removed": fp.lines_removed,
                "description": fp.description,
            }
            for fp in patch.file_patches
        ]

        result.status = RepairLifecycleStatus.PATCH_GENERATED

        # ── Stage 3: Validation check ──────────────────────────────
        if patch.status.value == "rejected":
            detail = "; ".join(patch.validation_errors[:5]) or "patch rejected by validator"
            msg = f"Patch rejected after validation: {detail}"
            logger.warning("AIRepairEngine: %s (patch=%s)", msg, patch.patch_id)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        if not patch.file_patches:
            # Patch was not rejected but has no content — treat as failure
            msg = "Patch contains no file changes after generation — refusing to report as success"
            logger.warning("AIRepairEngine: %s (patch=%s)", msg, patch.patch_id)
            result.errors.append(msg)
            result.status = RepairLifecycleStatus.FAILED
            return result

        result.status = RepairLifecycleStatus.PATCH_VALIDATED
        logger.info(
            "AIRepairEngine: plan=%s patch=%s files=%d risk=%s status=%s",
            plan.plan_id, patch.patch_id,
            len(patch.file_patches), result.risk_level, result.status.value,
        )
        return result

    # ── Backward-compat shim ───────────────────────────────────────────

    def generate_plan(self, diagnosis_result: dict[str, Any]) -> RepairPlan | None:
        """Legacy single-call interface returning a lightweight RepairPlan.

        Returns None only on hard failure.  Logs all failures — does NOT
        silently swallow exceptions.

        Prefer generate_plan_and_patch() for new code.
        """
        try:
            result = self.generate_plan_and_patch(diagnosis_result)
        except Exception as exc:
            # Should never reach here because generate_plan_and_patch catches
            # all exceptions, but we guard anyway.
            logger.error("AIRepairEngine.generate_plan: unexpected exception: %s", exc, exc_info=True)
            return None

        if not result.success:
            logger.warning(
                "AIRepairEngine.generate_plan: repair failed — status=%s errors=%s",
                result.status.value, result.errors,
            )
            return None

        # Return a lightweight wrapper for callers expecting the old API
        patch_diff = ""
        if result.patch_contents:
            patch_diff = "\n---\n".join(
                pc.get("unified_diff", "") for pc in result.patch_contents
            )

        return RepairPlan(
            target_file=result.affected_files[0] if result.affected_files else "",
            description=result.description,
            patch=patch_diff,
            risk_level=result.risk_level,
            estimated_impact=result.affected_files,
        )
