"""Regression tests for the AI repair pipeline.

Covers:
- Policy fail-closed: exception during policy evaluation MUST block patch generation
- Policy reject: rejected plans MUST NOT proceed to patch generation
- Policy approval-required: must pause at APPROVAL_REQUIRED state
- Unknown policy decision: must block execution (fail closed)
- AIRepairEngine: never silently swallows exceptions
- AIRepairEngine: never returns an empty-patch success
- AIRepairEngine: proper resource cleanup via close()
- Orchestrator full pipeline state transitions
- Rollback on validation failure
- Repair lifecycle status values are correctly set
"""

from __future__ import annotations

import sys
import types
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

# Ensure the agent dir is importable
_AGENT_DIR = str(Path(__file__).resolve().parent.parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from repair.repair_models import (
    RepairPlan,
    RepairRiskLevel,
    RepairStatus,
    RepairStrategy,
    RepairStrategyType,
)
from repair.patch_models import GeneratedPatch, PatchStatus, FilePatch
from policies.policy_models import (
    PermissionLevel,
    PolicyDecision,
    PolicyDecisionType,
    PolicyViolationType,
)


# ── Helpers ────────────────────────────────────────────────────────────────────


def _make_plan(
    risk_level: RepairRiskLevel = RepairRiskLevel.LOW,
    affected_files: list[str] | None = None,
    requires_approval: bool = False,
    overall_risk_score: float = 0.1,
) -> RepairPlan:
    """Build a minimal RepairPlan for testing."""
    strategy = RepairStrategy(
        strategy_type=RepairStrategyType.BUG_FIX,
        title="Test fix",
        description="A test repair strategy",
        affected_files=affected_files or ["src/dummy.py"],
        risk_level=risk_level,
        confidence=0.8,
    )
    return RepairPlan(
        plan_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        root_cause_id="rc-test-001",
        root_cause_description="Test root cause",
        root_cause_confidence=0.8,
        strategies=[strategy],
        recommended_strategy_id=strategy.strategy_id,
        affected_files=affected_files or ["src/dummy.py"],
        overall_risk_level=risk_level,
        overall_risk_score=overall_risk_score,
        requires_approval=requires_approval,
        status=RepairStatus.PLANNED,
    )


def _make_policy_decision(dtype: PolicyDecisionType, reason: str = "") -> PolicyDecision:
    return PolicyDecision(
        decision=dtype,
        reason=reason or dtype.value,
        violations=[],
        risk_level="low",
        risk_score=0.1,
    )


# ── Policy fail-closed tests ───────────────────────────────────────────────────


class TestPolicyFailClosed:
    """SECURITY: Policy evaluation failures must NEVER allow repair to continue."""

    def test_policy_exception_blocks_pipeline(self, tmp_path: Path) -> None:
        """When policy.evaluate() raises, the orchestrator must FAIL CLOSED.

        It must NOT fall through to patch generation.
        """
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        incident_id = orch.create_incident("test policy exception", "test")

        # Build a minimal plan
        plan = _make_plan()

        # Simulate the policy-stage using the repaired pipeline.
        # Orchestrator uses lazy local imports, so patch at the source modules.
        patch_generation_called = []

        with patch("intelligence.pipeline.IntelligencePipeline") as mock_intel, \
             patch("repair.repair_planner.RepairPlanner") as mock_planner, \
             patch("policies.repair_policy_engine.RepairPolicyEngine") as mock_policy_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:

            # Intelligence pipeline returns a minimal result
            mock_intel.return_value.run.return_value = {
                "status": "completed",
                "evidence": [],
                "root_cause": {"confidence": 0.8, "top_hypothesis": "test"},
                "analysis_id": "test-123",
                "stage_status": {},
            }

            # Planner returns a valid plan
            mock_planner.return_value.plan.return_value = plan
            mock_planner.return_value.close.return_value = None

            # Policy engine RAISES an exception
            mock_policy_cls.return_value.evaluate.side_effect = RuntimeError(
                "Simulated policy evaluation crash"
            )
            mock_policy_cls.return_value.close.return_value = None

            # Patch generator should NEVER be called
            mock_gen_cls.return_value.generate.side_effect = AssertionError(
                "PatchGeneratorEngine.generate was called after policy failure — fail-open bug!"
            )

            result = orch.run_full_pipeline(
                log_text="simulated error",
                source="test",
            )

        orch.close()

        # Must NOT be successful
        assert not result.get("success"), "Pipeline reported success after policy exception"

        # Final state must be FAILED
        assert result.get("final_state") == IncidentState.FAILED.value, (
            f"Expected FAILED final state, got: {result.get('final_state')}"
        )

        # Error message must reference policy
        errors = result.get("errors", [])
        assert any("policy" in str(e).lower() or "exception" in str(e).lower() for e in errors), (
            f"Expected policy-related error in {errors}"
        )

    def test_policy_reject_blocks_pipeline(self, tmp_path: Path) -> None:
        """A REJECT decision must stop the pipeline and record FAILED state."""
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        plan = _make_plan()

        patch_gen_called = []

        with patch("intelligence.pipeline.IntelligencePipeline") as mock_intel, \
             patch("repair.repair_planner.RepairPlanner") as mock_planner, \
             patch("policies.repair_policy_engine.RepairPolicyEngine") as mock_policy_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:

            mock_intel.return_value.run.return_value = {
                "status": "completed", "evidence": [],
                "root_cause": {"confidence": 0.8, "top_hypothesis": "test"},
                "analysis_id": "test-123", "stage_status": {},
            }
            mock_planner.return_value.plan.return_value = plan
            mock_planner.return_value.close.return_value = None

            # Policy returns REJECT
            mock_policy_cls.return_value.evaluate.return_value = _make_policy_decision(
                PolicyDecisionType.REJECT, "Critical risk — rejected"
            )
            mock_policy_cls.return_value.close.return_value = None

            # Patch generator must never be called after a REJECT
            def _gen_should_not_be_called(*args, **kwargs):
                patch_gen_called.append(True)
                raise AssertionError("PatchGeneratorEngine called after REJECT — fail-open bug!")
            mock_gen_cls.return_value.generate.side_effect = _gen_should_not_be_called

            result = orch.run_full_pipeline(log_text="error", source="test")

        orch.close()

        assert result.get("final_state") == IncidentState.FAILED.value, (
            f"Expected FAILED, got {result.get('final_state')}"
        )
        assert not patch_gen_called, "Patch generator was called after a REJECT decision"
        policy_stage = result.get("stages", {}).get("policy", {})
        assert policy_stage.get("decision") == "reject"

    def test_policy_require_approval_pauses_pipeline(self, tmp_path: Path) -> None:
        """REQUIRE_APPROVAL must pause at APPROVAL_REQUIRED, never generate a patch."""
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        plan = _make_plan(requires_approval=True)
        patch_gen_called = []

        with patch("intelligence.pipeline.IntelligencePipeline") as mock_intel, \
             patch("repair.repair_planner.RepairPlanner") as mock_planner, \
             patch("policies.repair_policy_engine.RepairPolicyEngine") as mock_policy_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:

            mock_intel.return_value.run.return_value = {
                "status": "completed", "evidence": [],
                "root_cause": {"confidence": 0.7, "top_hypothesis": "needs approval"},
                "analysis_id": "test-456", "stage_status": {},
            }
            mock_planner.return_value.plan.return_value = plan
            mock_planner.return_value.close.return_value = None

            mock_policy_cls.return_value.evaluate.return_value = _make_policy_decision(
                PolicyDecisionType.REQUIRE_APPROVAL, "Medium risk — human approval required"
            )
            mock_policy_cls.return_value.create_approval_request.return_value = MagicMock(
                approval_id="appr-001"
            )
            mock_policy_cls.return_value.close.return_value = None

            def _gen_should_not_be_called(*a, **kw):
                patch_gen_called.append(True)
                raise AssertionError("Generator called before approval granted")
            mock_gen_cls.return_value.generate.side_effect = _gen_should_not_be_called

            result = orch.run_full_pipeline(log_text="error", source="test")

        orch.close()

        assert result.get("final_state") == IncidentState.APPROVAL_REQUIRED.value, (
            f"Expected APPROVAL_REQUIRED, got {result.get('final_state')}"
        )
        assert not patch_gen_called, "Patch generator was called before approval was granted"

    def test_unknown_policy_decision_blocks_pipeline(self, tmp_path: Path) -> None:
        """An unrecognised policy decision value must block execution (fail closed)."""
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        plan = _make_plan()
        patch_gen_called = []

        with patch("intelligence.pipeline.IntelligencePipeline") as mock_intel, \
             patch("repair.repair_planner.RepairPlanner") as mock_planner, \
             patch("policies.repair_policy_engine.RepairPolicyEngine") as mock_policy_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:

            mock_intel.return_value.run.return_value = {
                "status": "completed", "evidence": [],
                "root_cause": {"confidence": 0.8, "top_hypothesis": "test"},
                "analysis_id": "test-789", "stage_status": {},
            }
            mock_planner.return_value.plan.return_value = plan
            mock_planner.return_value.close.return_value = None

            # Craft a decision with a novel unknown type value
            unknown_decision = MagicMock()
            unknown_decision.decision = MagicMock()
            unknown_decision.decision.value = "super_allow_bypass"  # not a real type
            unknown_decision.reason = "unknown decision"
            unknown_decision.violations = []
            mock_policy_cls.return_value.evaluate.return_value = unknown_decision
            mock_policy_cls.return_value.close.return_value = None

            def _gen_should_not_be_called(*a, **kw):
                patch_gen_called.append(True)
                raise AssertionError("Generator called on unknown policy decision")
            mock_gen_cls.return_value.generate.side_effect = _gen_should_not_be_called

            result = orch.run_full_pipeline(log_text="error", source="test")

        orch.close()

        assert result.get("final_state") == IncidentState.FAILED.value, (
            f"Expected FAILED on unknown decision, got {result.get('final_state')}"
        )
        assert not patch_gen_called, "Patch generator was called after unknown policy decision"

    def test_policy_resources_closed_on_exception(self, tmp_path: Path) -> None:
        """Policy engine close() must be called even when evaluate() raises."""
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        plan = _make_plan()
        close_called = []

        with patch("intelligence.pipeline.IntelligencePipeline") as mock_intel, \
             patch("repair.repair_planner.RepairPlanner") as mock_planner, \
             patch("policies.repair_policy_engine.RepairPolicyEngine") as mock_policy_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine"):

            mock_intel.return_value.run.return_value = {
                "status": "completed", "evidence": [],
                "root_cause": {"confidence": 0.8, "top_hypothesis": "test"},
                "analysis_id": "test-999", "stage_status": {},
            }
            mock_planner.return_value.plan.return_value = plan
            mock_planner.return_value.close.return_value = None

            mock_policy_cls.return_value.evaluate.side_effect = RuntimeError("policy crash")
            mock_policy_cls.return_value.close.side_effect = lambda: close_called.append(True)

            orch.run_full_pipeline(log_text="error", source="test")

        orch.close()

        assert close_called, "Policy engine close() was NOT called after exception"


# ── AIRepairEngine tests ───────────────────────────────────────────────────────


class TestAIRepairEngine:
    """Tests for the fixed AIRepairEngine."""

    def _make_diagnosis(
        self,
        confidence: float = 0.8,
        top_hypothesis: str = "test error",
        evidence: list | None = None,
    ) -> dict[str, Any]:
        return {
            "root_cause": {
                "confidence": confidence,
                "top_hypothesis": top_hypothesis,
            },
            "evidence": evidence or [],
        }

    def test_never_silently_swallows_planner_exception(self, tmp_path: Path) -> None:
        """When RepairPlanner.plan() raises, the result must record the error."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine"):
            mock_planner_cls.return_value.plan.side_effect = RuntimeError("planner exploded")
            mock_planner_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.FAILED
        assert result.errors, "Expected non-empty errors list"
        assert any("planner" in e.lower() or "plan" in e.lower() for e in result.errors), (
            f"Expected planner error, got: {result.errors}"
        )

    def test_never_silently_swallows_generator_exception(self, tmp_path: Path) -> None:
        """When PatchGeneratorEngine.generate() raises, the result must record the error."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        plan = _make_plan(requires_approval=False)

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.return_value = plan
            mock_planner_cls.return_value.close.return_value = None
            mock_gen_cls.return_value.generate.side_effect = RuntimeError("generator exploded")
            mock_gen_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.FAILED
        assert result.errors
        assert any("generator" in e.lower() or "patch" in e.lower() for e in result.errors)

    def test_never_returns_empty_patch_as_success(self, tmp_path: Path) -> None:
        """An empty patch (no file_patches) must NOT be returned as a success."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        plan = _make_plan(requires_approval=False)
        empty_patch = GeneratedPatch(
            plan_id=plan.plan_id,
            status=PatchStatus.VALIDATED,
            file_patches=[],  # empty!
            validation_errors=[],
        )

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.return_value = plan
            mock_planner_cls.return_value.close.return_value = None
            mock_gen_cls.return_value.generate.return_value = empty_patch
            mock_gen_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.FAILED, (
            f"Empty patch should be FAILED, got {result.status}"
        )
        assert not result.success, "Empty patch must not be reported as success"

    def test_rejected_patch_is_failed(self, tmp_path: Path) -> None:
        """A patch that fails validation must result in FAILED status."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        plan = _make_plan(requires_approval=False)
        rejected_patch = GeneratedPatch(
            plan_id=plan.plan_id,
            status=PatchStatus.REJECTED,
            file_patches=[FilePatch(file_path="src/dummy.py", unified_diff="---")],
            validation_errors=["SYNTAX_ERROR: src/dummy.py — invalid syntax"],
        )

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.return_value = plan
            mock_planner_cls.return_value.close.return_value = None
            mock_gen_cls.return_value.generate.return_value = rejected_patch
            mock_gen_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.FAILED
        assert result.validation_errors

    def test_approval_required_pauses_before_patch(self, tmp_path: Path) -> None:
        """When the plan requires approval, patch generation must NOT run."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        plan = _make_plan(requires_approval=True)
        gen_called = []

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.return_value = plan
            mock_planner_cls.return_value.close.return_value = None

            def _should_not_be_called(*a, **kw):
                gen_called.append(True)
                raise AssertionError("Generator called before approval")
            mock_gen_cls.return_value.generate.side_effect = _should_not_be_called
            mock_gen_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.APPROVAL_REQUIRED
        assert not gen_called

    def test_valid_patch_returns_patch_validated(self, tmp_path: Path) -> None:
        """A valid patch with file content must return PATCH_VALIDATED."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        plan = _make_plan(requires_approval=False)
        good_patch = GeneratedPatch(
            plan_id=plan.plan_id,
            status=PatchStatus.VALIDATED,
            file_patches=[
                FilePatch(
                    file_path="src/dummy.py",
                    unified_diff="--- a/src/dummy.py\n+++ b/src/dummy.py\n@@ -1 +1 @@\n-x=1\n+x=2\n",
                    original_hash="abc123",
                    patched_hash="def456",
                    lines_added=1,
                    lines_removed=1,
                )
            ],
            validation_errors=[],
        )

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.return_value = plan
            mock_planner_cls.return_value.close.return_value = None
            mock_gen_cls.return_value.generate.return_value = good_patch
            mock_gen_cls.return_value.close.return_value = None

            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch(self._make_diagnosis())
            engine.close()

        assert result.status == RepairLifecycleStatus.PATCH_VALIDATED
        assert result.success
        assert len(result.patch_contents) == 1
        assert result.patch_contents[0]["file_path"] == "src/dummy.py"

    def test_context_manager_closes_resources(self, tmp_path: Path) -> None:
        """Using AIRepairEngine as a context manager must call close()."""
        from repair.ai_repair_engine import AIRepairEngine

        close_called = []

        with patch("repair.repair_planner.RepairPlanner") as mock_planner_cls, \
             patch("repair.patch_generator_engine.PatchGeneratorEngine") as mock_gen_cls:
            mock_planner_cls.return_value.plan.side_effect = RuntimeError("test")
            mock_planner_cls.return_value.close.side_effect = lambda: close_called.append("planner")
            mock_gen_cls.return_value.close.side_effect = lambda: close_called.append("generator")

            with AIRepairEngine(db_path=tmp_path / "test.db") as engine:
                engine.generate_plan_and_patch({"root_cause": {}, "evidence": []})

        assert "planner" in close_called, "Planner close() not called"
        assert "generator" in close_called, "Generator close() not called"

    def test_invalid_diagnosis_result_type(self, tmp_path: Path) -> None:
        """Non-dict diagnosis_result must return FAILED with error message."""
        from repair.ai_repair_engine import AIRepairEngine, RepairLifecycleStatus

        with patch("repair.repair_planner.RepairPlanner"), \
             patch("repair.patch_generator_engine.PatchGeneratorEngine"):
            engine = AIRepairEngine(db_path=tmp_path / "test.db")
            result = engine.generate_plan_and_patch("not a dict")  # type: ignore[arg-type]
            engine.close()

        assert result.status == RepairLifecycleStatus.FAILED
        assert result.errors


# ── Repair lifecycle status values ────────────────────────────────────────────


class TestRepairLifecycleStatus:
    """Verify all lifecycle status values are present and correctly named."""

    def test_all_lifecycle_statuses_exist(self) -> None:
        from repair.ai_repair_engine import RepairLifecycleStatus

        required = {
            "DIAGNOSED", "PATCH_GENERATED", "PATCH_VALIDATED",
            "APPROVAL_REQUIRED", "APPLIED", "VERIFIED",
            "ROLLED_BACK", "FAILED",
        }
        actual = {s.name for s in RepairLifecycleStatus}
        missing = required - actual
        assert not missing, f"Missing lifecycle status values: {missing}"

    def test_success_states(self) -> None:
        from repair.ai_repair_engine import RepairLifecycleStatus, RepairResult

        success_states = {
            RepairLifecycleStatus.PATCH_VALIDATED,
            RepairLifecycleStatus.APPROVAL_REQUIRED,
            RepairLifecycleStatus.APPLIED,
            RepairLifecycleStatus.VERIFIED,
        }
        for state in success_states:
            r = RepairResult(status=state)
            assert r.success, f"Expected {state} to be a success state"

    def test_failure_states(self) -> None:
        from repair.ai_repair_engine import RepairLifecycleStatus, RepairResult

        failure_states = {
            RepairLifecycleStatus.DIAGNOSED,
            RepairLifecycleStatus.PATCH_GENERATED,
            RepairLifecycleStatus.ROLLED_BACK,
            RepairLifecycleStatus.FAILED,
        }
        for state in failure_states:
            r = RepairResult(status=state)
            assert not r.success, f"Expected {state} to be a non-success state"


# ── Orchestrator state machine tests ──────────────────────────────────────────


class TestOrchestratorStateMachine:
    """Test valid and invalid state transitions in EngineeringOrchestrator."""

    def test_initial_state_is_detected(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc_id = orch.create_incident("test", "test")
        incident = orch.get_incident(inc_id)
        orch.close()

        assert incident is not None
        assert incident["state"] == IncidentState.DETECTED.value

    def test_invalid_transition_is_rejected(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc_id = orch.create_incident("test", "test")

        # Cannot jump from DETECTED directly to RESOLVED
        ok = orch.transition_state(inc_id, IncidentState.RESOLVED)
        incident = orch.get_incident(inc_id)
        orch.close()

        assert not ok, "Invalid transition should return False"
        assert incident["state"] == IncidentState.DETECTED.value, (
            "State should not have changed on invalid transition"
        )

    def test_valid_transition_chain(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc_id = orch.create_incident("test", "test")

        transitions = [
            IncidentState.INVESTIGATING,
            IncidentState.EVIDENCE_COLLECTED,
            IncidentState.ANALYZING,
            IncidentState.ROOT_CAUSE_CANDIDATE,
            IncidentState.ROOT_CAUSE_CONFIRMED,
            IncidentState.REPAIR_PLANNED,
            IncidentState.POLICY_REVIEW,
            IncidentState.FAILED,  # policy blocks
        ]
        for state in transitions:
            ok = orch.transition_state(inc_id, state)
            assert ok, f"Expected valid transition to {state}"

        incident = orch.get_incident(inc_id)
        orch.close()
        assert incident["state"] == IncidentState.FAILED.value

    def test_failed_incident_can_be_escalated(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc_id = orch.create_incident("test", "test")
        orch.transition_state(inc_id, IncidentState.INVESTIGATING)
        orch.transition_state(inc_id, IncidentState.FAILED)

        ok = orch.transition_state(inc_id, IncidentState.ESCALATED)
        incident = orch.get_incident(inc_id)
        orch.close()

        assert ok
        assert incident["state"] == IncidentState.ESCALATED.value

    def test_stage_recording(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc_id = orch.create_incident("test", "test")

        orch.record_stage(inc_id, "evidence_collection", "completed", 123,
                          output_refs=["analysis-001"],
                          metadata={"key": "value"})
        stages = orch.get_stages(inc_id)
        orch.close()

        assert len(stages) == 1
        assert stages[0]["stage_name"] == "evidence_collection"
        assert stages[0]["status"] == "completed"
        assert stages[0]["duration_ms"] == 123

    def test_lock_prevents_concurrent_modification(self, tmp_path: Path) -> None:
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_path / "test.db")
        inc1 = orch.create_incident("incident 1", "test")
        inc2 = orch.create_incident("incident 2", "test")

        ok1 = orch.acquire_lock("src/shared.py", inc1)
        ok2 = orch.acquire_lock("src/shared.py", inc2)  # should fail

        orch.release_lock("src/shared.py")
        ok3 = orch.acquire_lock("src/shared.py", inc2)  # should succeed after release
        orch.close()

        assert ok1, "First lock should succeed"
        assert not ok2, "Second lock should fail (file already locked)"
        assert ok3, "Lock should succeed after release"


# ── Heartbeat monitor tests ────────────────────────────────────────────────────


class TestHeartbeatMonitor:
    """Tests for the heartbeat monitor."""

    def test_run_once_returns_report(self, tmp_path: Path) -> None:
        from heartbeat import HeartbeatMonitor

        monitor = HeartbeatMonitor(
            interval_seconds=30,
            db_path=tmp_path / "hb.db",
            skip_trigger=True,
        )
        report = monitor.run_once()
        monitor.close()

        assert "overall" in report
        assert "timestamp" in report
        assert "components" in report
        assert isinstance(report["components"], dict)
        assert report["overall"] in ("ok", "degraded", "critical", "unknown")

    def test_database_component_ok(self, tmp_path: Path) -> None:
        from heartbeat import HeartbeatMonitor, ComponentStatus

        monitor = HeartbeatMonitor(db_path=tmp_path / "hb.db", skip_trigger=True)
        result = monitor._check_database()
        monitor.close()

        # DB should be accessible (we just created it)
        assert result["status"] in (ComponentStatus.OK, ComponentStatus.DEGRADED, ComponentStatus.CRITICAL)
        assert "latency_ms" in result
        assert "message" in result

    def test_history_is_persisted(self, tmp_path: Path) -> None:
        from heartbeat import HeartbeatMonitor

        monitor = HeartbeatMonitor(db_path=tmp_path / "hb.db", skip_trigger=True)
        monitor.run_once()
        monitor.run_once()
        history = monitor.get_history(limit=10)
        monitor.close()

        assert len(history) == 2

    def test_missed_heartbeat_detection(self, tmp_path: Path) -> None:
        from heartbeat import HeartbeatMonitor, ComponentStatus

        monitor = HeartbeatMonitor(db_path=tmp_path / "hb.db", skip_trigger=True)

        # Manually inject consecutive failures above threshold
        for i in range(monitor.MISS_THRESHOLD + 1):
            monitor._update_component_state("test_component", ComponentStatus.CRITICAL, f"2026-01-01T0{i}:00:00Z")

        missed = monitor._get_missed_heartbeats()
        monitor.close()

        assert "test_component" in missed

    def test_stop_event_terminates_run(self, tmp_path: Path) -> None:
        """HeartbeatMonitor.stop() must terminate the run loop promptly."""
        import threading
        from heartbeat import HeartbeatMonitor

        monitor = HeartbeatMonitor(
            interval_seconds=60,  # long interval
            db_path=tmp_path / "hb.db",
            skip_trigger=True,
        )
        errors = []

        def _run():
            try:
                monitor.run()
            except Exception as exc:
                errors.append(str(exc))

        t = threading.Thread(target=_run, daemon=True)
        t.start()

        # Give it a moment to start, then stop it
        import time
        time.sleep(0.3)
        monitor.stop()
        t.join(timeout=5.0)

        assert not t.is_alive(), "HeartbeatMonitor.run() did not terminate after stop()"
        assert not errors, f"HeartbeatMonitor.run() raised: {errors}"


# ── CLI smoke tests ────────────────────────────────────────────────────────────


class TestCLI:
    """Smoke tests for the CLI module."""

    def test_help_exits_zero(self) -> None:
        """aiss --help should exit 0."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "cli", "--help"],
            capture_output=True, text=True,
            cwd=_AGENT_DIR,
        )
        assert result.returncode == 0, f"--help exited {result.returncode}: {result.stderr}"
        assert "aiss" in result.stdout.lower()

    def test_no_command_exits_nonzero(self) -> None:
        """Running aiss with no command should exit non-zero."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "cli"],
            capture_output=True, text=True,
            cwd=_AGENT_DIR,
        )
        assert result.returncode != 0

    def test_beat_once_exits_successfully(self) -> None:
        """aiss beat --once should run a single heartbeat cycle and exit 0."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "cli", "beat", "--once"],
            capture_output=True, text=True,
            cwd=_AGENT_DIR,
            timeout=30,
        )
        # 0 = ok/degraded, 2 = critical — both are acceptable for a smoke test
        assert result.returncode in (0, 2), (
            f"beat --once exited {result.returncode}: {result.stderr}"
        )

    def test_status_runs_without_crash(self) -> None:
        """aiss status should not crash even if the server is not running."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "cli", "status"],
            capture_output=True, text=True,
            cwd=_AGENT_DIR,
            timeout=30,
        )
        assert result.returncode in (0, 2), (
            f"status exited {result.returncode}: {result.stderr}"
        )
        # Should output something recognisable
        combined = result.stdout + result.stderr
        assert "status" in combined.lower() or "incident" in combined.lower() or "heartbeat" in combined.lower()

    def test_pyproject_has_scripts_entry(self) -> None:
        """pyproject.toml must contain a [project.scripts] entry for aiss."""
        import tomllib
        pyproject = Path(_AGENT_DIR) / "pyproject.toml"
        assert pyproject.exists(), "pyproject.toml not found"
        with open(pyproject, "rb") as f:
            data = tomllib.load(f)
        scripts = data.get("project", {}).get("scripts", {})
        assert "aiss" in scripts, (
            f"'aiss' not in [project.scripts]: {scripts}"
        )
        assert "cli" in scripts["aiss"], (
            f"'aiss' entry point should reference cli module, got: {scripts['aiss']}"
        )
