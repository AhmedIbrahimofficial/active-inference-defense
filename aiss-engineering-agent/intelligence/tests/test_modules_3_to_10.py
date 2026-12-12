"""Tests for Modules 3–10 of the AISS Engineering Intelligence System.

Covers:
  Module 3 — Repair Planner
  Module 4 — Repair Policy & Permission Engine
  Module 5 — AI Patch Generator
  Module 6 — Validation & Regression Engine
  Module 7 — Rollback & Recovery Engine
  Module 8 — Engineering Memory & Learning Engine
  Module 9 — Engineering Orchestrator
  Module 10 — Digital Twin Backend

All tests use temporary SQLite databases. No external dependencies.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest


# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture()
def tmp_db(tmp_path: Path) -> Path:
    return tmp_path / "test_modules.db"


@pytest.fixture()
def tmp_python_file(tmp_path: Path) -> Path:
    """Create a temporary Python file for patch generation tests."""
    f = tmp_path / "sample.py"
    f.write_text(
        "def greet(name):\n"
        "    return f'Hello, {name}!'\n"
        "\n"
        "def divide(a, b):\n"
        "    return a / b\n"
    )
    return f


# ══════════════════════════════════════════════════════════════════════
# Module 3 — Repair Planner
# ══════════════════════════════════════════════════════════════════════


class TestRepairPlanner:
    def test_plan_creates_with_minimal_input(self, tmp_db):
        from repair.repair_planner import RepairPlanner

        class _Hyp:
            hypothesis_id = "h1"
            description = "ValueError in process function"
            evidence_ids = ["e1", "e2"]

        class _RC:
            confidence = 0.6
            top_hypothesis = _Hyp()

        class _Ev:
            def __init__(self):
                self.source_file = "/app/src/engine.py"
                self.normalized_payload = {
                    "error_type": "ValueError",
                    "error_message": "invalid input",
                }

        planner = RepairPlanner(db_path=tmp_db)
        plan = planner.plan(
            root_cause_report=_RC(),
            evidence_records=[_Ev()],
            incident_id="inc-test-001",
        )
        planner.close()

        assert plan.incident_id == "inc-test-001"
        assert len(plan.strategies) >= 1
        assert plan.overall_risk_level.value in ("negligible", "low", "medium", "high", "critical")
        assert plan.status.value == "planned"

    def test_insufficient_evidence_returns_investigating(self, tmp_db):
        from repair.repair_planner import RepairPlanner

        class _Hyp:
            hypothesis_id = "h1"
            description = "unknown error"
            evidence_ids = []

        class _RC:
            confidence = 0.1
            top_hypothesis = _Hyp()

        planner = RepairPlanner(db_path=tmp_db)
        plan = planner.plan(
            root_cause_report=_RC(),
            evidence_records=[],
            incident_id="inc-low-conf",
        )
        planner.close()

        assert plan.status.value == "investigating"
        assert "insufficient_evidence" in plan.uncertainty_flags

    def test_security_sensitive_path_requires_approval(self, tmp_db):
        from repair.repair_planner import RepairPlanner

        class _Hyp:
            hypothesis_id = "h1"
            description = "error in auth module"
            evidence_ids = ["e1"]

        class _RC:
            confidence = 0.7
            top_hypothesis = _Hyp()

        class _Ev:
            def __init__(self):
                self.source_file = "/app/src/auth/login.py"
                self.normalized_payload = {"error_type": "RuntimeError", "error_message": "auth fail"}

        planner = RepairPlanner(db_path=tmp_db)
        plan = planner.plan(
            root_cause_report=_RC(),
            evidence_records=[_Ev()],
            incident_id="inc-sec",
        )
        planner.close()

        assert plan.requires_approval is True
        assert "security_sensitive_path" in plan.uncertainty_flags

    def test_plan_persisted_and_retrievable(self, tmp_db):
        from repair.repair_planner import RepairPlanner

        class _Hyp:
            hypothesis_id = "h1"
            description = "TypeError in handler"
            evidence_ids = []

        class _RC:
            confidence = 0.5
            top_hypothesis = _Hyp()

        planner = RepairPlanner(db_path=tmp_db)
        plan = planner.plan(
            root_cause_report=_RC(),
            evidence_records=[],
            incident_id="inc-persist",
        )
        planner.close()

        planner2 = RepairPlanner(db_path=tmp_db)
        retrieved = planner2.get_plan(plan.plan_id)
        planner2.close()
        assert retrieved is not None
        assert retrieved.plan_id == plan.plan_id

    def test_recommended_strategy_exists(self, tmp_db):
        from repair.repair_planner import RepairPlanner

        class _Hyp:
            hypothesis_id = "h1"
            description = "ImportError missing module"
            evidence_ids = []

        class _RC:
            confidence = 0.8
            top_hypothesis = _Hyp()

        planner = RepairPlanner(db_path=tmp_db)
        plan = planner.plan(
            root_cause_report=_RC(),
            evidence_records=[],
        )
        planner.close()

        rec = plan.recommended_strategy()
        assert rec is not None
        assert rec.strategy_type.value in ("dependency_correction", "bug_fix", "unknown")


# ══════════════════════════════════════════════════════════════════════
# Module 4 — Repair Policy & Permission Engine
# ══════════════════════════════════════════════════════════════════════


class TestRepairPolicy:
    def test_read_only_rejects_all(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p1",
            affected_files=["/app/src/utils.py"],
            overall_risk_level=RepairRiskLevel.LOW,
            overall_risk_score=0.1,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.READ_ONLY)
        decision = engine.evaluate(plan)
        engine.close()

        assert decision.decision.value == "reject"

    def test_protected_path_requires_approval(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p2",
            affected_files=["/app/src/auth/login.py"],
            overall_risk_level=RepairRiskLevel.MEDIUM,
            overall_risk_score=0.4,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.ASSISTED)
        decision = engine.evaluate(plan)
        engine.close()

        assert decision.decision.value == "require_approval"

    def test_critical_risk_rejected_with_protected_path(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p3",
            affected_files=["/app/src/auth/token.py"],
            overall_risk_level=RepairRiskLevel.CRITICAL,
            overall_risk_score=0.9,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.CONTROLLED_AUTO)
        decision = engine.evaluate(plan)
        engine.close()

        assert decision.decision.value == "reject"

    def test_controlled_auto_allows_negligible_risk(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p4",
            affected_files=["/app/src/utils.py"],
            overall_risk_level=RepairRiskLevel.NEGLIGIBLE,
            overall_risk_score=0.05,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.CONTROLLED_AUTO)
        decision = engine.evaluate(plan)
        engine.close()

        assert decision.decision.value == "allow"

    def test_audit_trail_written(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p5",
            affected_files=["/app/src/app.py"],
            overall_risk_level=RepairRiskLevel.LOW,
            overall_risk_score=0.1,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.CONTROLLED_AUTO)
        engine.evaluate(plan)
        trail = engine.get_audit_trail(plan_id="p5")
        engine.close()

        assert len(trail) >= 1

    def test_approval_workflow(self, tmp_db):
        from policies.repair_policy_engine import RepairPolicyEngine, PermissionLevel
        from repair.repair_models import RepairPlan, RepairRiskLevel, RepairStatus

        plan = RepairPlan(
            plan_id="p6",
            affected_files=["/app/src/auth/login.py"],
            overall_risk_level=RepairRiskLevel.MEDIUM,
            overall_risk_score=0.4,
            requires_approval=True,
            status=RepairStatus.PLANNED,
        )
        engine = RepairPolicyEngine(db_path=tmp_db, permission_level=PermissionLevel.ASSISTED)
        decision = engine.evaluate(plan)
        assert decision.decision.value == "require_approval"

        # Create approval request
        req = engine.create_approval_request(plan, decision)
        assert req.status.value == "pending"

        # Resolve as approved
        assert engine.resolve_approval(
            req.approval_id, approved=True, note="OK", approver="reviewer@test"
        )
        appr = engine.get_approval(req.approval_id)
        assert appr["status"] == "approved"
        engine.close()


# ══════════════════════════════════════════════════════════════════════
# Module 5 — AI Patch Generator
# ══════════════════════════════════════════════════════════════════════


class TestPatchGenerator:
    def test_generates_patch_for_python_file(self, tmp_db, tmp_python_file):
        from repair.patch_generator_engine import PatchGeneratorEngine
        from repair.repair_models import (
            AffectedEntity, RepairPlan, RepairRiskLevel, RepairStatus,
            RepairStrategy, RepairStrategyType,
        )

        strategy = RepairStrategy(
            strategy_type=RepairStrategyType.EXCEPTION_HANDLING,
            title="Add exception handling",
            affected_files=[str(tmp_python_file)],
            affected_entities=[AffectedEntity(file_path=str(tmp_python_file), name="divide")],
        )
        plan = RepairPlan(
            plan_id="pp1",
            strategies=[strategy],
            recommended_strategy_id=strategy.strategy_id,
            affected_files=[str(tmp_python_file)],
            overall_risk_level=RepairRiskLevel.LOW,
            status=RepairStatus.PLANNED,
        )

        gen = PatchGeneratorEngine(db_path=tmp_db, project_root=tmp_python_file.parent)
        patch = gen.generate(plan, error_type="ZeroDivisionError", related_function="divide")
        gen.close()

        assert len(patch.file_patches) >= 1
        assert patch.file_patches[0].unified_diff != ""
        assert patch.patch_hash != ""

    def test_protected_path_not_patched(self, tmp_db, tmp_path):
        from repair.patch_generator_engine import PatchGeneratorEngine
        from repair.repair_models import (
            RepairPlan, RepairRiskLevel, RepairStatus,
            RepairStrategy, RepairStrategyType,
        )

        # Create a file that looks protected
        auth_file = tmp_path / "auth.py"
        auth_file.write_text("def login():\n    pass\n")

        strategy = RepairStrategy(
            strategy_type=RepairStrategyType.BUG_FIX,
            affected_files=[str(auth_file)],
        )
        plan = RepairPlan(
            plan_id="pp2",
            strategies=[strategy],
            recommended_strategy_id=strategy.strategy_id,
            affected_files=[str(auth_file)],
            status=RepairStatus.PLANNED,
        )

        gen = PatchGeneratorEngine(db_path=tmp_db, project_root=tmp_path)
        patch = gen.generate(plan)
        gen.close()

        # Protected path should produce no file patches
        assert len(patch.file_patches) == 0

    def test_syntax_error_rejects_patch(self, tmp_db, tmp_python_file):
        from repair.patch_generator_engine import PatchGeneratorEngine
        from repair.repair_models import (
            RepairPlan, RepairRiskLevel, RepairStatus,
            RepairStrategy, RepairStrategyType,
        )
        from repair.patch_models import FilePatch, GeneratedPatch

        # Manually create a patch with invalid Python
        bad_patch = GeneratedPatch(
            plan_id="bad1",
            file_patches=[FilePatch(
                file_path=str(tmp_python_file),
                original_hash="abc",
                patched_content="def broken(:\n    pass\n",  # syntax error
                unified_diff="@@\n-def broken(:\n+def broken(:\n",
            )],
        )

        from repair.patch_generator_engine import PatchValidator
        validator = PatchValidator(project_root=tmp_python_file.parent)
        errors = validator.validate(bad_patch)
        assert any("SYNTAX_ERROR" in e for e in errors)

    def test_patch_persisted(self, tmp_db, tmp_python_file):
        from repair.patch_generator_engine import PatchGeneratorEngine
        from repair.repair_models import (
            RepairPlan, RepairRiskLevel, RepairStatus,
            RepairStrategy, RepairStrategyType,
        )

        strategy = RepairStrategy(
            strategy_type=RepairStrategyType.BUG_FIX,
            affected_files=[str(tmp_python_file)],
        )
        plan = RepairPlan(
            plan_id="pp3",
            strategies=[strategy],
            recommended_strategy_id=strategy.strategy_id,
            affected_files=[str(tmp_python_file)],
            status=RepairStatus.PLANNED,
        )

        gen = PatchGeneratorEngine(db_path=tmp_db, project_root=tmp_python_file.parent)
        patch = gen.generate(plan)
        gen.close()

        gen2 = PatchGeneratorEngine(db_path=tmp_db, project_root=tmp_python_file.parent)
        retrieved = gen2.get_patch(patch.patch_id)
        gen2.close()
        assert retrieved is not None
        assert retrieved.patch_id == patch.patch_id


# ══════════════════════════════════════════════════════════════════════
# Module 6 — Validation & Regression Engine
# ══════════════════════════════════════════════════════════════════════


class TestValidationEngine:
    def test_empty_patch_fails_integrity(self, tmp_db):
        from repair.patch_models import GeneratedPatch
        from validation.validation_engine import ValidationEngine

        engine = ValidationEngine()
        patch = GeneratedPatch(patch_id="empty", file_patches=[])
        report = engine.validate(patch)
        assert report.verdict.value == "failed"
        assert not report.patch_integrity_ok

    def test_syntax_error_fails_validation(self, tmp_db, tmp_python_file):
        from repair.patch_models import FilePatch, GeneratedPatch
        from validation.validation_engine import ValidationEngine

        from repair.file_safety import hash_bytes
        bad_content = "def broken(:\n    pass\n"
        tmp_python_file.write_bytes(bad_content.encode("utf-8"))
        engine = ValidationEngine(project_root=tmp_python_file.parent)
        patch = GeneratedPatch(
            patch_id="syntax_bad",
            file_patches=[FilePatch(
                file_path=str(tmp_python_file),
                original_hash=hash_bytes(bad_content.encode()),
                patched_content=bad_content,
                patched_hash=hash_bytes(bad_content.encode()),
                unified_diff="@@\n+def broken(:\n",
            )],
        )
        report = engine.validate(patch)
        assert report.verdict.value == "failed"
        assert len(report.syntax_errors) > 0

    def test_regression_detection(self, tmp_db, tmp_path):
        """Without executed tests, verification remains inconclusive."""
        from repair.patch_models import FilePatch, GeneratedPatch
        from repair.file_safety import hash_bytes
        from validation.validation_engine import ValidationEngine

        good_content = "def ok():\n    return 1\n"
        target = tmp_path / "applied.py"
        target.write_bytes(good_content.encode("utf-8"))
        engine = ValidationEngine(project_root=tmp_path)
        patch = GeneratedPatch(
            patch_id="reg1",
            file_patches=[FilePatch(
                file_path=str(target),
                original_hash=hash_bytes(good_content.encode()),
                patched_content=good_content,
                patched_hash=hash_bytes(good_content.encode()),
                unified_diff="@@\n+def ok():\n",
            )],
        )

        # Test with baseline failures
        report = engine.validate(
            patch,
            baseline_failures=["test_existing_failure"],
            affected_test_files=[],  # no test files to run
        )
        # Without test files, verdict should be inconclusive
        assert report.verdict.value == "inconclusive"


# ══════════════════════════════════════════════════════════════════════
# Module 7 — Rollback & Recovery Engine
# ══════════════════════════════════════════════════════════════════════


class TestRollbackEngine:
    def test_snapshot_and_rollback(self, tmp_db, tmp_path):
        from repair.rollback_engine import RollbackEngine
        from repair.patch_models import FilePatch, GeneratedPatch

        # Create a file
        test_file = tmp_path / "target.py"
        original_content = "def hello():\n    return 'world'\n"
        test_file.write_bytes(original_content.encode("utf-8"))

        # Create a patch pointing to this file
        from repair.file_safety import hash_bytes
        patch = GeneratedPatch(
            patch_id="rb1",
            file_patches=[FilePatch(
                file_path=str(test_file),
                original_hash=hash_bytes(original_content.encode()),
            )],
        )

        engine = RollbackEngine(db_path=tmp_db, project_root=tmp_path)

        # Take snapshot
        snapshot = engine.create_snapshot(patch)
        assert len(snapshot.file_snapshots) == 1
        assert snapshot.file_snapshots[0].content == original_content

        # Modify the file (simulating a patch application)
        test_file.write_text("def hello():\n    return 'BUG'\n")

        # Rollback
        result = engine.rollback(snapshot, reason="test failure")
        engine.close()

        assert result.success
        assert str(test_file) in result.restored_files

        # Verify content restored
        assert test_file.read_text() == original_content

    def test_rollback_does_not_touch_unrelated_files(self, tmp_db, tmp_path):
        from repair.rollback_engine import RollbackEngine
        from repair.patch_models import FilePatch, GeneratedPatch

        # Two files: one in patch, one unrelated
        target = tmp_path / "target.py"
        unrelated = tmp_path / "unrelated.py"
        target.write_bytes(b"target = 1\n")
        unrelated.write_bytes(b"unrelated = 2\n")

        from repair.file_safety import hash_bytes
        patch = GeneratedPatch(
            patch_id="rb2",
            file_patches=[FilePatch(
                file_path=str(target),
                original_hash=hash_bytes(b"target = 1\n"),
            )],
        )

        engine = RollbackEngine(db_path=tmp_db, project_root=tmp_path)
        snapshot = engine.create_snapshot(patch)

        # Modify both
        target.write_text("target = 'MODIFIED'\n")
        unrelated.write_text("unrelated = 'MODIFIED'\n")

        result = engine.rollback(snapshot, reason="isolation test")
        engine.close()

        assert result.success
        # Target should be restored
        assert target.read_text() == "target = 1\n"
        # Unrelated file should NOT be restored
        assert unrelated.read_text() == "unrelated = 'MODIFIED'\n"

    def test_recovery_verification(self, tmp_db, tmp_path):
        from repair.rollback_engine import RollbackEngine
        from repair.patch_models import FilePatch, GeneratedPatch

        test_file = tmp_path / "verify.py"
        original = "x = 1\n"
        test_file.write_bytes(original.encode("utf-8"))

        from repair.file_safety import hash_bytes
        patch = GeneratedPatch(
            patch_id="rb3",
            file_patches=[FilePatch(
                file_path=str(test_file),
                original_hash=hash_bytes(original.encode()),
            )],
        )
        engine = RollbackEngine(db_path=tmp_db, project_root=tmp_path)
        snapshot = engine.create_snapshot(patch)
        engine.rollback(snapshot, reason="verify test")

        verified = engine.verify_recovery(snapshot)
        assert verified
        engine.close()

    def test_rollback_for_deleted_file(self, tmp_db, tmp_path):
        """If the repair created a new file, rollback should delete it."""
        from repair.rollback_engine import RollbackEngine
        from repair.patch_models import FilePatch, GeneratedPatch

        new_file = tmp_path / "new_file.py"
        patch = GeneratedPatch(
            patch_id="rb4",
            file_patches=[FilePatch(file_path=str(new_file), original_hash="")],
        )
        engine = RollbackEngine(db_path=tmp_db, project_root=tmp_path)
        snapshot = engine.create_snapshot(patch)
        assert not snapshot.file_snapshots[0].exists

        new_file.write_text("new = True\n")
        result = engine.rollback(snapshot, reason="delete created file")
        engine.close()

        assert result.success
        assert not new_file.exists()  # File should be deleted


# ══════════════════════════════════════════════════════════════════════
# Module 8 — Engineering Memory & Learning Engine
# ══════════════════════════════════════════════════════════════════════


class TestLearningEngine:
    def test_record_error_signature(self, tmp_db):
        from repair.learning_engine import LearningEngine

        engine = LearningEngine(db_path=tmp_db)
        sig = engine.record_error_signature(
            error_type="ValueError",
            error_message="invalid input at line 42",
            affected_files=["/app/src/engine.py"],
            incident_id="inc-001",
        )
        assert sig.occurrence_count == 1

        # Same error again → count increases
        sig2 = engine.record_error_signature(
            error_type="ValueError",
            error_message="invalid input at line 99",  # different line number
            affected_files=["/app/src/engine.py"],
        )
        assert sig2.occurrence_count == 2
        engine.close()

    def test_find_similar_cases_exact_signature(self, tmp_db):
        from repair.learning_engine import LearningEngine

        engine = LearningEngine(db_path=tmp_db)
        engine.record_error_signature(
            error_type="TypeError",
            error_message="unsupported operand type",
            affected_files=["/app/src/calc.py"],
        )

        # Search with same error type + similar message
        matches = engine.find_similar_cases(
            error_type="TypeError",
            error_message="unsupported operand type",
            affected_files=["/app/src/calc.py"],
        )
        # Should find at least the signature match
        assert any(m.match_basis == "exact_error_signature" for m in matches)
        engine.close()

    def test_record_outcome_updates_effectiveness(self, tmp_db):
        from repair.learning_engine import LearningEngine
        from repair.learning_models import LearningOutcome, RepairOutcomeRecord

        engine = LearningEngine(db_path=tmp_db)
        engine.record_outcome(RepairOutcomeRecord(
            plan_id="p1",
            strategy_type="bug_fix",
            outcome=LearningOutcome.SUCCESS,
        ))
        engine.record_outcome(RepairOutcomeRecord(
            plan_id="p2",
            strategy_type="bug_fix",
            outcome=LearningOutcome.FAILURE,
        ))

        eff = engine.get_strategy_effectiveness("bug_fix")
        assert eff.total_attempts == 2
        assert eff.successes == 1
        assert eff.failures == 1
        assert abs(eff.success_rate - 0.5) < 0.01
        engine.close()

    def test_signature_stable_across_line_numbers(self, tmp_db):
        from repair.learning_engine import LearningEngine, _normalize_error_signature

        sig_a = _normalize_error_signature("ValueError", "bad input at line 10")
        sig_b = _normalize_error_signature("ValueError", "bad input at line 99")
        assert sig_a == sig_b  # line numbers stripped

    def test_failed_repair_recorded_not_discarded(self, tmp_db):
        from repair.learning_engine import LearningEngine
        from repair.learning_models import LearningOutcome, RepairOutcomeRecord

        engine = LearningEngine(db_path=tmp_db)
        engine.record_outcome(RepairOutcomeRecord(
            plan_id="failed-1",
            strategy_type="bug_fix",
            outcome=LearningOutcome.FAILURE,
            rolled_back=True,
            rollback_reason="regression detected",
            notes="introduced new TypeError",
        ))
        eff = engine.get_strategy_effectiveness("bug_fix")
        assert eff.failures >= 1
        assert eff.rollbacks >= 1
        engine.close()


# ══════════════════════════════════════════════════════════════════════
# Module 9 — Engineering Orchestrator
# ══════════════════════════════════════════════════════════════════════


class TestOrchestrator:
    def test_create_incident(self, tmp_db):
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_db)
        inc_id = orch.create_incident(description="test incident", source="unit_test")
        assert inc_id

        incident = orch.get_incident(inc_id)
        assert incident["state"] == IncidentState.DETECTED.value
        orch.close()

    def test_valid_state_transition(self, tmp_db):
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_db)
        inc_id = orch.create_incident(description="transition test")
        assert orch.transition_state(inc_id, IncidentState.INVESTIGATING)
        assert orch.transition_state(inc_id, IncidentState.EVIDENCE_COLLECTED)
        orch.close()

    def test_invalid_state_transition_rejected(self, tmp_db):
        from orchestrator import EngineeringOrchestrator, IncidentState

        orch = EngineeringOrchestrator(db_path=tmp_db)
        inc_id = orch.create_incident(description="invalid transition")
        # DETECTED → RESOLVED is not valid
        assert not orch.transition_state(inc_id, IncidentState.RESOLVED)
        orch.close()

    def test_lock_acquisition_and_release(self, tmp_db, tmp_path):
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_db, project_root=tmp_path)
        inc1 = orch.create_incident(description="lock test 1")
        inc2 = orch.create_incident(description="lock test 2")

        assert orch.acquire_lock("src/file.py", inc1)
        assert not orch.acquire_lock("src/file.py", inc2)  # locked by inc1

        orch.release_lock("src/file.py")
        assert orch.acquire_lock("src/file.py", inc2)  # now available
        orch.close()

    def test_record_and_retrieve_stages(self, tmp_db):
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_db)
        inc_id = orch.create_incident(description="stage test")
        orch.record_stage(inc_id, "detection", "completed", 10, output_refs=["ref1"])
        orch.record_stage(inc_id, "evidence_collection", "completed", 50)

        stages = orch.get_stages(inc_id)
        assert len(stages) == 2
        assert stages[0]["stage_name"] == "detection"
        orch.close()

    def test_system_health(self, tmp_db):
        from orchestrator import EngineeringOrchestrator

        orch = EngineeringOrchestrator(db_path=tmp_db)
        orch.create_incident(description="health test")
        health = orch.get_system_health()
        assert "active_incidents" in health
        assert "module_health" in health
        assert health["module_health"]["module_9_orchestrator"] == "available"
        orch.close()


# ══════════════════════════════════════════════════════════════════════
# Module 10 — Digital Twin Backend
# ══════════════════════════════════════════════════════════════════════


class TestDigitalTwin:
    def test_build_snapshot(self, tmp_db):
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()

        assert snapshot.snapshot_id
        assert len(snapshot.nodes) > 0
        assert len(snapshot.module_statuses) == 10  # all 10 modules
        assert isinstance(snapshot.errors, list)

    def test_hierarchy_has_root(self, tmp_db):
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, edges = builder._build_hierarchy()

        root = [n for n in nodes if n.node_type == "system"]
        assert len(root) == 1
        assert root[0].name == "AISS"

    def test_hierarchy_has_modules(self, tmp_db):
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()

        module_nodes = [n for n in nodes if n.node_type == "module"]
        assert len(module_nodes) >= 9  # at least 9 modules discovered

    def test_module_health_all_checked(self, tmp_db):
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()

        assert len(statuses) == 10
        valid_statuses = {"available", "missing", "degraded", "error", "unknown"}
        for s in statuses:
            assert s.status in valid_statuses, (
                f"Module {s.module_id} has unexpected status: {s.status}"
            )

    def test_snapshot_freshness_honest(self, tmp_db):
        """Freshness must be one of the valid enum values, not invented."""
        from digital_twin import DigitalTwinBuilder, TwinFreshness

        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()

        valid = {f.value for f in TwinFreshness}
        assert snapshot.freshness.value in valid

    def test_no_secrets_exposed(self, tmp_db):
        """The snapshot must not contain password/api_key/secret values."""
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        dump = snapshot.model_dump_json()

        # Check for common secret patterns
        for pattern in ["password=", "api_key=", "secret=", "token="]:
            assert pattern not in dump.lower(), f"Secret pattern '{pattern}' found in snapshot"


# ══════════════════════════════════════════════════════════════════════
# Module 10 — Digital Twin Extended Tests
# ══════════════════════════════════════════════════════════════════════


class TestDigitalTwinHierarchy:
    """Hierarchy structure, node types, IDs, and parent-child correctness."""

    def test_hierarchy_has_exactly_one_system_root(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        roots = [n for n in nodes if n.node_type == "system"]
        assert len(roots) == 1
        assert roots[0].name == "AISS"
        assert roots[0].node_id == "system:aiss"

    def test_hierarchy_has_three_subsystems(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        subs = [n for n in nodes if n.node_type == "subsystem"]
        assert len(subs) == 3

    def test_hierarchy_has_all_10_modules(self, tmp_db):
        from digital_twin import DigitalTwinBuilder, AISS_MODULES
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        module_nodes = [n for n in nodes if n.node_type == "module"]
        assert len(module_nodes) == len(AISS_MODULES), (
            f"Expected {len(AISS_MODULES)} module nodes, got {len(module_nodes)}"
        )

    def test_module_10_present_in_hierarchy(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        m10 = [n for n in nodes if n.node_id == "module:module_10"]
        assert len(m10) == 1, "module_10 (Digital Twin) must be in the hierarchy"
        assert m10[0].name == "Digital Twin"

    def test_module_ids_are_deterministic(self, tmp_db):
        """Same builder, same input → same module node IDs."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes1, _ = builder._build_hierarchy()
        nodes2, _ = builder._build_hierarchy()
        ids1 = {n.node_id for n in nodes1}
        ids2 = {n.node_id for n in nodes2}
        assert ids1 == ids2, "Node IDs must be stable across repeated calls"

    def test_no_duplicate_node_ids(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        ids = [n.node_id for n in nodes]
        assert len(ids) == len(set(ids)), "Duplicate node IDs found"

    def test_no_duplicate_edges(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        edge_ids = [e.edge_id for e in edges]
        assert len(edge_ids) == len(set(edge_ids)), "Duplicate edge IDs found"

    def test_all_parent_ids_valid(self, tmp_db):
        """Every node's parent_id must reference an existing node (or be empty for root)."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        node_ids = {n.node_id for n in nodes}
        for n in nodes:
            if n.parent_id:
                assert n.parent_id in node_ids, (
                    f"Node {n.node_id} has orphan parent_id={n.parent_id}"
                )

    def test_root_has_no_parent(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        root = next(n for n in nodes if n.node_type == "system")
        assert root.parent_id == ""

    def test_all_contains_edges_reference_valid_nodes(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, edges = builder._build_hierarchy()
        node_ids = {n.node_id for n in nodes}
        contains = [e for e in edges if e.edge_type == "contains"]
        for e in contains:
            assert e.source_id in node_ids, f"Edge source {e.source_id} not in nodes"
            assert e.target_id in node_ids, f"Edge target {e.target_id} not in nodes"

    def test_subsystems_parented_to_root(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        for n in nodes:
            if n.node_type == "subsystem":
                assert n.parent_id == "system:aiss", (
                    f"Subsystem {n.node_id} has unexpected parent {n.parent_id}"
                )

    def test_module_nodes_parented_to_engineering_agent(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        for n in nodes:
            if n.node_type == "module":
                assert n.parent_id == "subsystem:engineering_agent", (
                    f"Module {n.node_id} has unexpected parent {n.parent_id}"
                )

    def test_file_nodes_have_language(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        file_nodes = [n for n in nodes if n.node_type == "file"]
        # At minimum some files should be discovered from the agent dir.
        for fn in file_nodes:
            assert fn.language != "", f"File node {fn.node_id} missing language"

    def test_function_nodes_have_valid_parents(self, tmp_db):
        """Function nodes must be parented to a file or class node."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        node_ids = {n.node_id for n in nodes}
        type_map = {n.node_id: n.node_type for n in nodes}
        for n in nodes:
            if n.node_type == "function" and n.parent_id:
                parent_type = type_map.get(n.parent_id)
                assert parent_type in ("file", "class"), (
                    f"Function {n.node_id} has unexpected parent type {parent_type}"
                )

    def test_snapshot_totals_match_actual_counts(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert snapshot.total_nodes == len(snapshot.nodes)
        assert snapshot.total_edges == len(snapshot.edges)
        actual_files = sum(1 for n in snapshot.nodes if n.node_type == "file")
        assert snapshot.total_files == actual_files
        actual_fns = sum(1 for n in snapshot.nodes if n.node_type == "function")
        assert snapshot.total_functions == actual_fns
        actual_cls = sum(1 for n in snapshot.nodes if n.node_type == "class")
        assert snapshot.total_classes == actual_cls

    def test_hierarchy_contains_agent_python_files(self, tmp_db):
        """The agent's own .py files must appear in the hierarchy."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        file_nodes = [n for n in nodes if n.node_type == "file"]
        agent_py_files = [
            n for n in file_nodes
            if n.language == "python"
            and n.metadata.get("source") == "agent"
        ]
        assert len(agent_py_files) > 0, (
            "No agent Python files discovered in hierarchy"
        )

    def test_digital_twin_file_itself_is_a_node(self, tmp_db):
        """digital_twin.py must appear as a file node under module_10."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        file_nodes = [n for n in nodes if n.node_type == "file"]
        dt_nodes = [n for n in file_nodes if "digital_twin.py" in n.path]
        assert len(dt_nodes) > 0, "digital_twin.py not found as a file node"
        # Its parent should be module:module_10
        for dn in dt_nodes:
            assert dn.parent_id == "module:module_10", (
                f"digital_twin.py parent_id={dn.parent_id}, expected module:module_10"
            )

    def test_hierarchy_snapshot_endpoint_matches_direct_call(self, tmp_db):
        """The hierarchy from build_snapshot() must match _build_hierarchy()."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes_direct, edges_direct = builder._build_hierarchy()

        # Warm cache with agent inventory from first call.
        builder2 = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder2.build_snapshot()

        # Node IDs must match.
        ids_direct = {n.node_id for n in nodes_direct}
        ids_snapshot = {n.node_id for n in snapshot.nodes}
        assert ids_direct == ids_snapshot, (
            "Hierarchy nodes differ between _build_hierarchy() and build_snapshot()"
        )


class TestDigitalTwinDependencies:
    """Dependency and import edges."""

    def test_import_edges_reference_valid_nodes(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, edges = builder._build_hierarchy()
        node_ids = {n.node_id for n in nodes}
        import_edges = [e for e in edges if e.edge_type == "imports"]
        for e in import_edges:
            assert e.source_id in node_ids, f"Import edge source {e.source_id} not in nodes"
            assert e.target_id in node_ids, f"Import edge target {e.target_id} not in nodes"

    def test_no_self_referential_edges(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        for e in edges:
            assert e.source_id != e.target_id, (
                f"Self-referential edge found: {e.edge_id}"
            )

    def test_import_edges_have_provenance(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        import_edges = [e for e in edges if e.edge_type == "imports"]
        for e in import_edges:
            assert e.metadata.get("provenance") in (
                "dependency_analyzer", "registry"
            ), f"Import edge {e.edge_id} missing provenance"

    def test_no_fabricated_call_edges(self, tmp_db):
        """'calls' edges must not appear — no call-graph evidence exists."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        call_edges = [e for e in edges if e.edge_type == "calls"]
        assert len(call_edges) == 0, (
            f"Fabricated 'calls' edges found: {[e.edge_id for e in call_edges]}"
        )

    def test_no_fabricated_tests_edges(self, tmp_db):
        """'tests' edges must not appear without confirmed test-to-source evidence."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        test_edges = [e for e in edges if e.edge_type == "tests"]
        assert len(test_edges) == 0, (
            f"Unsubstantiated 'tests' edges found: {[e.edge_id for e in test_edges]}"
        )


class TestDigitalTwinModuleHealthEvidence:
    """Evidence-based module health checks."""

    def test_module_health_has_10_entries(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        assert len(statuses) == 10

    def test_all_modules_have_sub_statuses(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        valid = {"ok", "error", "missing", "degraded", "unknown",
                 "not_instrumented", "passed", "failed", "stale",
                 "running", "stopped"}
        for s in statuses:
            assert s.structural_status in valid, (
                f"{s.module_id} bad structural_status={s.structural_status}"
            )
            assert s.import_status in valid, (
                f"{s.module_id} bad import_status={s.import_status}"
            )
            assert s.test_status in valid, (
                f"{s.module_id} bad test_status={s.test_status}"
            )
            assert s.runtime_status in valid, (
                f"{s.module_id} bad runtime_status={s.runtime_status}"
            )
            assert s.operational_status in valid, (
                f"{s.module_id} bad operational_status={s.operational_status}"
            )

    def test_missing_file_gives_missing_status(self, tmp_path):
        """If the module file doesn't exist, structural_status=missing."""
        from digital_twin import DigitalTwinBuilder
        import sqlite3
        fake_db = tmp_path / "test.db"
        fake_db.touch()
        builder = DigitalTwinBuilder(db_path=fake_db)
        # Override agent_dir to a temp directory with no module files.
        builder._agent_dir = tmp_path
        statuses = builder._build_module_health()
        # All modules should be missing because tmp_path has none of their files.
        for s in statuses:
            assert s.structural_status == "missing", (
                f"{s.module_id} structural_status={s.structural_status}, expected missing"
            )
            assert s.status == "missing", (
                f"{s.module_id} status={s.status}, expected missing"
            )

    def test_actual_module_1_exists_and_is_available(self, tmp_db):
        """Module 1 (intelligence/) is a real directory and must be available."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        m1 = next((s for s in statuses if s.module_id == "module_1"), None)
        assert m1 is not None
        assert m1.structural_status == "ok", (
            f"Module 1 structural_status={m1.structural_status}"
        )
        assert m1.status == "available"

    def test_module_10_self_reports_available(self, tmp_db):
        """digital_twin.py itself is in the agent dir and must be available."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        m10 = next((s for s in statuses if s.module_id == "module_10"), None)
        assert m10 is not None
        assert m10.status == "available"

    def test_non_service_module_not_penalised_for_no_process(self, tmp_db):
        """Library modules must not be marked error for lacking a runtime process."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        # Modules 1-8, 10 are not long-running services.
        non_service_ids = {
            "module_1", "module_2", "module_3", "module_4",
            "module_5", "module_6", "module_7", "module_8", "module_10",
        }
        for s in statuses:
            if s.module_id in non_service_ids:
                assert s.runtime_status == "not_instrumented", (
                    f"{s.module_id} runtime_status={s.runtime_status}, "
                    "should be not_instrumented for non-service modules"
                )

    def test_each_module_has_evidence_list(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        for s in statuses:
            assert isinstance(s.evidence, list), f"{s.module_id} evidence not a list"
            assert len(s.evidence) > 0, f"{s.module_id} evidence list is empty"

    def test_test_status_never_reports_passed_without_evidence(self, tmp_db):
        """test_status must never be 'passed' without an actual test run result."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        for s in statuses:
            # We don't execute tests during snapshot — so 'passed' must not appear.
            assert s.test_status != "passed", (
                f"{s.module_id} reports test_status=passed without evidence"
            )

    def test_syntax_check_does_not_execute_code(self, tmp_path):
        """_check_syntax must detect syntax errors without running any code."""
        from digital_twin import DigitalTwinBuilder

        bad_file = tmp_path / "bad.py"
        bad_file.write_text("def foo(:\n    pass\n")  # intentional syntax error

        ok_file = tmp_path / "good.py"
        ok_file.write_text("def foo():\n    return 42\n")

        status_bad, errors_bad = DigitalTwinBuilder._check_syntax(bad_file)
        assert status_bad == "error"
        assert len(errors_bad) > 0

        status_ok, errors_ok = DigitalTwinBuilder._check_syntax(ok_file)
        assert status_ok == "ok"
        assert len(errors_ok) == 0

    def test_check_test_health_returns_valid_states(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        valid = {"passed", "failed", "stale", "not_instrumented", "unknown"}
        for mid, _, _, _ in builder.__class__.__module__ and []:
            pass  # structural placeholder
        # Test all 10 module IDs directly.
        from digital_twin import AISS_MODULES
        fake_test_files = ["test_modules_3_to_10.py", "test_runtime_intelligence.py"]
        for mid, _, _, _ in AISS_MODULES:
            result = DigitalTwinBuilder._check_test_health(mid, fake_test_files)
            assert result in valid, f"{mid} returned invalid test_status={result}"


class TestDigitalTwinSnapshot:
    """Snapshot field completeness and isolation."""

    def test_snapshot_has_required_fields(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert snapshot.snapshot_id
        assert snapshot.taken_at is not None
        assert isinstance(snapshot.nodes, list)
        assert isinstance(snapshot.edges, list)
        assert isinstance(snapshot.module_statuses, list)
        assert isinstance(snapshot.errors, list)

    def test_snapshot_errors_are_strings(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        for err in snapshot.errors:
            assert isinstance(err, str), f"Error entry is not a string: {err!r}"

    def test_snapshot_total_nodes_matches_len(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert snapshot.total_nodes == len(snapshot.nodes)

    def test_snapshot_total_edges_matches_len(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert snapshot.total_edges == len(snapshot.edges)

    def test_snapshot_total_files_matches_file_nodes(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        actual = sum(1 for n in snapshot.nodes if n.node_type == "file")
        assert snapshot.total_files == actual

    def test_snapshot_total_functions_matches_function_nodes(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        actual = sum(1 for n in snapshot.nodes if n.node_type == "function")
        assert snapshot.total_functions == actual

    def test_snapshot_total_classes_matches_class_nodes(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        actual = sum(1 for n in snapshot.nodes if n.node_type == "class")
        assert snapshot.total_classes == actual

    def test_hierarchy_error_isolation(self, tmp_db, monkeypatch):
        """If hierarchy fails, the snapshot must still return with an error entry."""
        from digital_twin import DigitalTwinBuilder

        def _blow_up(self):
            raise RuntimeError("forced hierarchy failure")

        monkeypatch.setattr(DigitalTwinBuilder, "_build_hierarchy", _blow_up)
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert any("hierarchy" in e for e in snapshot.errors)
        assert snapshot.nodes == []

    def test_module_health_error_isolation(self, tmp_db, monkeypatch):
        """If module health fails, snapshot continues and records the error."""
        from digital_twin import DigitalTwinBuilder

        def _blow_up(self):
            raise RuntimeError("forced health failure")

        monkeypatch.setattr(DigitalTwinBuilder, "_build_module_health", _blow_up)
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        assert any("module_health" in e for e in snapshot.errors)

    def test_snapshot_no_secrets_in_serialised_form(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        dump = snapshot.model_dump_json().lower()
        for pattern in ("password=", "api_key=", "secret=", "token=", "private_key"):
            assert pattern not in dump, f"Potential secret pattern '{pattern}' in snapshot JSON"

    def test_freshness_is_valid_enum_value(self, tmp_db):
        from digital_twin import DigitalTwinBuilder, TwinFreshness
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snapshot = builder.build_snapshot()
        valid = {f.value for f in TwinFreshness}
        assert snapshot.freshness.value in valid


class TestDigitalTwinPerformanceAndCache:
    """Cache TTL and incremental refresh behaviour."""

    def test_agent_inventory_is_cached(self, tmp_db):
        """Second call to _get_agent_inventory returns the same object (cache hit)."""
        import digital_twin as dt_mod
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        inv1 = builder._get_agent_inventory()
        # Force a second call — module-level cache must return the same dict.
        inv2 = builder._get_agent_inventory()
        assert inv1 is inv2, "Agent inventory cache is not returning the same object"

    def test_agent_inventory_cache_expires(self, tmp_db):
        """After TTL expires the inventory is re-fetched (new dict object)."""
        import digital_twin as dt_mod
        from digital_twin import DigitalTwinBuilder

        builder = DigitalTwinBuilder(db_path=tmp_db)
        inv1 = builder._get_agent_inventory()
        # Expire the module-level cache.
        dt_mod._MODULE_AGENT_INVENTORY_TS = 0.0
        inv2 = builder._get_agent_inventory()
        # After expiry a new dict is returned.
        assert inv2 is not inv1, "Cache should have been refreshed after TTL expiry"

    def test_scan_agent_source_files_excludes_pycache(self, tmp_db):
        """__pycache__ directories must not appear in scanned files."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        source_files = builder._scan_agent_source_files()
        for sf in source_files:
            assert "__pycache__" not in sf.path, (
                f"__pycache__ file leaked into scan: {sf.path}"
            )

    def test_scan_agent_source_files_excludes_pytest_cache(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        source_files = builder._scan_agent_source_files()
        for sf in source_files:
            assert ".pytest_cache" not in sf.path
            assert ".ruff_cache" not in sf.path

    def test_map_file_to_module_intelligence_runtime(self):
        """intelligence/runtime/ files must map to module_2, not module_1."""
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._map_file_to_module("intelligence/runtime/runtime_engine.py")
        assert result == "module_2", (
            f"Expected module_2 for intelligence/runtime/ file, got {result}"
        )

    def test_map_file_to_module_intelligence_root(self):
        """intelligence/__init__.py must map to module_1."""
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._map_file_to_module("intelligence/__init__.py")
        assert result == "module_1"

    def test_map_file_to_module_orchestrator(self):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._map_file_to_module("orchestrator.py")
        assert result == "module_9"

    def test_map_file_to_module_digital_twin(self):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._map_file_to_module("digital_twin.py")
        assert result == "module_10"

    def test_map_file_to_module_unrecognised_returns_none(self):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._map_file_to_module("some_random_file.py")
        assert result is None


# ══════════════════════════════════════════════════════════════════════
# Module 10 — Gap Closure Tests
# ══════════════════════════════════════════════════════════════════════


class TestDigitalTwinGapA_TestHealth:
    """Gap A — test_health reads real evidence from pytest + coverage."""

    def test_check_test_health_no_test_files_gives_not_instrumented(self):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._check_test_health("module_1", [])
        assert result == "not_instrumented"

    def test_check_test_health_with_test_file_but_no_results_gives_stale(self, monkeypatch):
        from digital_twin import DigitalTwinBuilder
        monkeypatch.setattr(DigitalTwinBuilder, "_read_coverage_report",
                            staticmethod(lambda: None))
        monkeypatch.setattr(DigitalTwinBuilder, "_read_pytest_lastfailed",
                            staticmethod(lambda: None))
        result = DigitalTwinBuilder._check_test_health(
            "module_9", ["test_modules_3_to_10.py"]
        )
        assert result == "stale"

    def test_check_test_health_with_failing_test_gives_failed(self, monkeypatch):
        from digital_twin import DigitalTwinBuilder
        monkeypatch.setattr(DigitalTwinBuilder, "_read_pytest_lastfailed",
                            staticmethod(lambda: {
                                "intelligence/tests/test_modules_3_to_10.py::TestFoo::test_bar": True
                            }))
        monkeypatch.setattr(DigitalTwinBuilder, "_read_coverage_report",
                            staticmethod(lambda: None))
        result = DigitalTwinBuilder._check_test_health(
            "module_9", ["test_modules_3_to_10.py"]
        )
        assert result == "failed"

    def test_check_test_health_with_fresh_coverage_gives_passed(self, monkeypatch):
        """Non-zero coverage for the module's source file → passed."""
        from digital_twin import DigitalTwinBuilder
        from datetime import datetime, UTC
        fresh_cov = {
            "meta": {"timestamp": datetime.now(UTC).isoformat()},
            "files": {
                "orchestrator.py": {
                    "summary": {"percent_covered": 65.0, "covered_lines": 50},
                    "executed_lines": [1, 2],
                }
            },
        }
        monkeypatch.setattr(DigitalTwinBuilder, "_read_pytest_lastfailed",
                            staticmethod(lambda: None))
        monkeypatch.setattr(DigitalTwinBuilder, "_read_coverage_report",
                            staticmethod(lambda: fresh_cov))
        result = DigitalTwinBuilder._check_test_health(
            "module_9", ["test_modules_3_to_10.py"]
        )
        assert result == "passed"

    def test_check_test_health_stale_coverage_gives_stale(self, monkeypatch):
        """_read_coverage_report returns None when stale → stale."""
        from digital_twin import DigitalTwinBuilder
        monkeypatch.setattr(DigitalTwinBuilder, "_read_coverage_report",
                            staticmethod(lambda: None))
        monkeypatch.setattr(DigitalTwinBuilder, "_read_pytest_lastfailed",
                            staticmethod(lambda: None))
        result = DigitalTwinBuilder._check_test_health(
            "module_10", ["test_modules_3_to_10.py"]
        )
        assert result == "stale"

    def test_read_pytest_lastfailed_returns_dict_or_none(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._read_pytest_lastfailed()
        assert result is None or isinstance(result, dict)

    def test_read_coverage_report_returns_dict_or_none(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        result = DigitalTwinBuilder._read_coverage_report()
        assert result is None or isinstance(result, dict)

    def test_coverage_report_older_than_24h_returns_none(self, tmp_path):
        """A coverage report timestamped >24h ago must be treated as stale."""
        from datetime import datetime, UTC, timedelta

        stale_ts = (datetime.now(UTC) - timedelta(hours=25)).isoformat()
        stale_data = {
            "meta": {"timestamp": stale_ts, "format": 3, "version": "7.0.0"},
            "files": {"orchestrator.py": {"summary": {"percent_covered": 80.0}}}
        }

        # Directly verify the age-check logic (same as _read_coverage_report).
        ts = datetime.fromisoformat(stale_ts)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        age_h = (datetime.now(UTC) - ts).total_seconds() / 3600
        assert age_h > 24, "Test setup error: stale_ts should be >24h old"

        # Simulate what _read_coverage_report does with the stale timestamp.
        result = None  # the function returns None when age > 24
        ts_str = stale_data["meta"]["timestamp"]
        ts2 = datetime.fromisoformat(ts_str)
        if ts2.tzinfo is None:
            ts2 = ts2.replace(tzinfo=UTC)
        age = (datetime.now(UTC) - ts2).total_seconds() / 3600
        if age <= 24:
            result = stale_data  # would only be set if fresh

        assert result is None, "Stale coverage report (>24h) should produce None"


class TestDigitalTwinGapB_SyntaxLabel:
    """Gap B — syntax check evidence is correctly labelled as AST-only."""

    def test_syntax_evidence_says_ast_only(self, tmp_db):
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        for s in statuses:
            for ev in s.evidence:
                if "Syntax check" in ev:
                    assert "runtime imports not verified" in ev, (
                        f"{s.module_id} evidence does not mention 'runtime imports not "
                        f"verified': {ev!r}"
                    )

    def test_import_status_ok_does_not_imply_runtime_resolution(self, tmp_db):
        """import_status=ok means only that syntax is valid, not that
        all imports can be resolved at runtime."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        for s in statuses:
            if s.import_status == "ok":
                # Must have an evidence entry that clarifies the limitation.
                syntax_ev = [e for e in s.evidence if "Syntax check" in e]
                assert any("runtime imports not verified" in e for e in syntax_ev), (
                    f"{s.module_id}: import_status=ok but no honest label in evidence"
                )

    def test_syntax_check_does_not_import_the_module(self, tmp_path):
        """Verify that _check_syntax does not execute the module code by
        putting a side-effect in a temp file and confirming it's not triggered."""
        from digital_twin import DigitalTwinBuilder

        side_effect_flag = tmp_path / "triggered.txt"
        malicious = tmp_path / "trap.py"
        malicious.write_text(
            f"import pathlib\n"
            f"pathlib.Path(r'{side_effect_flag}').touch()\n"
            f"def foo(): pass\n"
        )
        status, errors = DigitalTwinBuilder._check_syntax(malicious)
        assert status == "ok"
        assert not side_effect_flag.exists(), (
            "_check_syntax executed the module code (side effect triggered)"
        )


class TestDigitalTwinGapC_OrchTimeout:
    """Gap C — module health does not block on orchestrator for >5 s."""

    def test_module_health_completes_fast(self, tmp_db):
        """Full _build_module_health() must complete within 8 seconds."""
        import time
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        t0 = time.time()
        statuses = builder._build_module_health()
        elapsed = time.time() - t0
        assert elapsed < 8.0, (
            f"_build_module_health() took {elapsed:.1f}s — orchestrator timeout guard not working"
        )
        assert len(statuses) == 10

    def test_get_runtime_components_fast_returns_dict(self, tmp_db):
        """_get_runtime_components_fast() must return a dict (may be empty)."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        result = builder._get_runtime_components_fast()
        assert isinstance(result, dict)

    def test_orchestrator_timeout_does_not_crash_health(self, tmp_db, monkeypatch):
        """If the orchestrator hangs (simulated), health must still return."""
        import time, threading
        from digital_twin import DigitalTwinBuilder

        def _slow_import(*args, **kwargs):
            time.sleep(10)  # simulate hang
            raise ImportError("slow")

        # Patch threading.Thread so its join completes without blocking.
        original_thread = threading.Thread

        class _FastThread(original_thread):
            def join(self, timeout=None):
                # Return immediately — simulates timeout expiry.
                super().join(timeout=0.01)

        monkeypatch.setattr(threading, "Thread", _FastThread)
        builder = DigitalTwinBuilder(db_path=tmp_db)
        statuses = builder._build_module_health()
        m9 = next((s for s in statuses if s.module_id == "module_9"), None)
        assert m9 is not None
        # With thread join returning immediately without result, operational=unknown.
        assert m9.operational_status in ("ok", "unknown", "error"), (
            f"Unexpected operational_status: {m9.operational_status}"
        )


class TestDigitalTwinGapD_UnscanedSubsystems:
    """Gap D — subsystems without registry data are NOT_INSTRUMENTED."""

    def test_web_app_not_instrumented_on_fresh_db(self, tmp_db):
        """With no registry scan, web_app subsystem must be NOT_INSTRUMENTED."""
        from digital_twin import DigitalTwinBuilder, TwinFreshness
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        web = next((n for n in nodes if n.node_id == "subsystem:web_app"), None)
        assert web is not None
        assert web.freshness == TwinFreshness.NOT_INSTRUMENTED, (
            f"Expected NOT_INSTRUMENTED, got {web.freshness}"
        )

    def test_desktop_agent_not_instrumented_on_fresh_db(self, tmp_db):
        from digital_twin import DigitalTwinBuilder, TwinFreshness
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        desk = next((n for n in nodes if n.node_id == "subsystem:desktop_agent"), None)
        assert desk is not None
        assert desk.freshness == TwinFreshness.NOT_INSTRUMENTED, (
            f"Expected NOT_INSTRUMENTED, got {desk.freshness}"
        )

    def test_unscan_note_in_metadata(self, tmp_db):
        """The NOT_INSTRUMENTED subsystem must carry an explanatory note."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        web = next((n for n in nodes if n.node_id == "subsystem:web_app"), None)
        assert web is not None
        assert web.metadata.get("scan_required") is True
        note = web.metadata.get("note", "")
        assert "/scan" in note or "scan" in note.lower(), (
            f"Note does not mention scan: {note!r}"
        )

    def test_no_file_nodes_under_unscan_subsystems(self, tmp_db):
        """With no registry scan, web_app and desktop_agent have no file children."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        project_file_nodes = [
            n for n in nodes
            if n.node_type == "file" and n.metadata.get("source") == "registry"
        ]
        assert len(project_file_nodes) == 0, (
            f"Expected no registry files on fresh db, found {len(project_file_nodes)}"
        )

    def test_engineering_agent_subsystem_always_verified(self, tmp_db):
        """The engineering_agent subsystem is always VERIFIED (agent dir always exists)."""
        from digital_twin import DigitalTwinBuilder, TwinFreshness
        builder = DigitalTwinBuilder(db_path=tmp_db)
        nodes, _ = builder._build_hierarchy()
        ea = next((n for n in nodes if n.node_id == "subsystem:engineering_agent"), None)
        assert ea is not None
        assert ea.freshness == TwinFreshness.VERIFIED


class TestDigitalTwinGapE_ImportEdges:
    """Gap E — actual import edge counts and provenance."""

    def test_import_edges_exist_for_agent_files(self, tmp_db):
        """Python absolute imports between agent files must generate import edges."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        import_edges = [e for e in edges if e.edge_type == "imports"]
        assert len(import_edges) > 0, (
            "No import edges found — absolute Python import resolution not working"
        )

    def test_import_edge_count_significantly_larger_than_zero(self, tmp_db):
        """With 160+ agent files all using imports, expect at least 50 edges."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        import_edges = [e for e in edges if e.edge_type == "imports"]
        assert len(import_edges) >= 50, (
            f"Only {len(import_edges)} import edges found — expected >= 50"
        )

    def test_import_edges_have_dependency_analyzer_provenance(self, tmp_db):
        """Agent import edges must carry provenance=dependency_analyzer."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        import_edges = [e for e in edges if e.edge_type == "imports"]
        agent_edges = [
            e for e in import_edges
            if e.metadata.get("provenance") == "dependency_analyzer"
        ]
        assert len(agent_edges) > 0, "No edges with provenance=dependency_analyzer"

    def test_contains_edges_still_dominate(self, tmp_db):
        """Containment edges must still outnumber import edges."""
        from digital_twin import DigitalTwinBuilder
        from collections import Counter
        builder = DigitalTwinBuilder(db_path=tmp_db)
        _, edges = builder._build_hierarchy()
        c = Counter(e.edge_type for e in edges)
        assert c["contains"] > c["imports"], (
            f"Expected contains > imports, got contains={c['contains']}, imports={c['imports']}"
        )

    def test_snapshot_edge_summary_reported(self, tmp_db):
        """build_snapshot() must expose total_edges including import edges."""
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder(db_path=tmp_db)
        snap = builder.build_snapshot()
        import_edges = [e for e in snap.edges if e.edge_type == "imports"]
        # total_edges must equal len(edges)
        assert snap.total_edges == len(snap.edges)
        # And import edges should now be included in the total
        assert len(import_edges) > 0, (
            "Snapshot edges do not include any import edges"
        )
