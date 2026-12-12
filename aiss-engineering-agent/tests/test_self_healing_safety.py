"""Controlled regression tests for repair authorization and filesystem safety."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from orchestrator import EngineeringOrchestrator, IncidentState
from policies.policy_models import PermissionLevel
from policies.repair_policy_engine import RepairPolicyEngine
from repair.file_safety import hash_bytes
from repair.patch_generator_engine import (
    PatchGeneratorEngine,
    PatchValidator,
    _make_unified_diff,
)
from repair.patch_models import FilePatch, GeneratedPatch, PatchStatus
from repair.repair_models import (
    RepairPlan,
    RepairRiskLevel,
    RepairStatus,
    RepairStrategy,
    RepairStrategyType,
)
from repair.rollback_engine import RollbackEngine
from validation.validation_engine import ValidationEngine
from validation.validation_models import ValidationReport, ValidationVerdict


def _project(tmp_path: Path) -> tuple[Path, Path, Path]:
    root = tmp_path / "project"
    root.mkdir()
    source = root / "app.py"
    source.write_text(
        "def normalize(value):\n    return value.strip()\n",
        encoding="utf-8",
    )
    tests = root / "tests"
    tests.mkdir()
    test_file = tests / "test_app.py"
    test_file.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
        "from app import normalize\n\n"
        "def test_none_is_rejected():\n"
        "    try:\n"
        "        normalize(None)\n"
        "    except ValueError:\n"
        "        return\n"
        "    raise AssertionError('ValueError was not raised')\n",
        encoding="utf-8",
    )
    return root, source, test_file


def _plan(source: Path, test_file: Path, incident_id: str = "") -> RepairPlan:
    strategy = RepairStrategy(
        strategy_type=RepairStrategyType.MISSING_VALIDATION,
        title="Reject missing input",
        description="Validate value before calling strip",
        affected_files=[str(source)],
        required_tests=[str(test_file)],
        risk_level=RepairRiskLevel.LOW,
        risk_score=0.1,
        confidence=0.9,
    )
    return RepairPlan(
        incident_id=incident_id,
        root_cause_id="root-cause-1",
        root_cause_description="normalize does not reject None",
        root_cause_confidence=0.9,
        strategies=[strategy],
        recommended_strategy_id=strategy.strategy_id,
        affected_files=[str(source)],
        overall_risk_level=strategy.risk_level,
        overall_risk_score=0.1,
        requires_approval=True,
        required_tests=[str(test_file)],
        status=RepairStatus.PLANNED,
    )


def _patch(source: Path, original: str, patched: str) -> GeneratedPatch:
    file_patch = FilePatch(
        file_path=str(source),
        original_hash=hash_bytes(original.encode()),
        patched_hash=hash_bytes(patched.encode()),
        original_content=original,
        patched_content=patched,
        unified_diff=_make_unified_diff(original, patched, str(source)),
        lines_added=1,
    )
    result = GeneratedPatch(file_patches=[file_patch], status=PatchStatus.VALIDATED)
    result.compute_patch_hash()
    return result


def _advance(orch: EngineeringOrchestrator, incident_id: str, final: IncidentState) -> None:
    states = [
        IncidentState.INVESTIGATING,
        IncidentState.EVIDENCE_COLLECTED,
        IncidentState.ANALYZING,
        IncidentState.ROOT_CAUSE_CANDIDATE,
        IncidentState.ROOT_CAUSE_CONFIRMED,
        IncidentState.REPAIR_PLANNED,
        IncidentState.POLICY_REVIEW,
    ]
    if final == IncidentState.APPROVAL_REQUIRED:
        states.append(final)
    else:
        states.extend([IncidentState.PATCH_GENERATED])
    for state in states:
        assert orch.transition_state(incident_id, state)


def _execution_result(incident_id: str) -> dict[str, Any]:
    return {
        "incident_id": incident_id,
        "stages": {},
        "final_state": "",
        "success": False,
        "errors": [],
    }


def test_generator_rejects_out_of_root_before_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("value = 1\n", encoding="utf-8")
    strategy = RepairStrategy(
        strategy_type=RepairStrategyType.MISSING_VALIDATION,
        affected_files=[str(outside)],
    )
    plan = RepairPlan(
        strategies=[strategy],
        recommended_strategy_id=strategy.strategy_id,
        affected_files=[str(outside)],
    )
    gen = PatchGeneratorEngine(db_path=tmp_path / "patches.db", project_root=root)
    monkeypatch.setattr(
        gen._ctx_collector,
        "collect",
        lambda *_args, **_kwargs: pytest.fail("out-of-root file was read"),
    )
    try:
        generated = gen.generate(plan)
    finally:
        gen.close()
    assert generated.status == PatchStatus.REJECTED
    assert generated.file_patches == []


def test_comment_only_patch_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    original = "value = 1\n"
    source.write_bytes(original.encode("utf-8"))
    generated = _patch(source, original, original + "# no behavioral change\n")
    errors = PatchValidator(project_root=tmp_path).validate(generated)
    assert any("NO_EFFECTIVE_CHANGE" in error for error in errors)


def test_concurrent_edit_blocks_apply_without_overwrite(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    original = "value = 1\n"
    source.write_bytes(original.encode("utf-8"))
    generated = _patch(source, original, "value = 2\n")
    gen = PatchGeneratorEngine(db_path=tmp_path / "patches.db", project_root=tmp_path)
    source.write_bytes(b"value = 99\n")
    try:
        with pytest.raises(ValueError, match="validation failed"):
            gen.apply_patch(generated)
    finally:
        gen.close()
    assert source.read_text(encoding="utf-8") == "value = 99\n"


def test_partial_multi_file_failure_restores_originals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = tmp_path / "first.py"
    second = tmp_path / "second.py"
    first.write_bytes(b"value = 1\n")
    second.write_bytes(b"value = 2\n")
    generated = GeneratedPatch(
        file_patches=[
            FilePatch(
                file_path=str(first),
                original_hash=hash_bytes(b"value = 1\n"),
                patched_hash=hash_bytes(b"value = 10\n"),
                original_content="value = 1\n",
                patched_content="value = 10\n",
                unified_diff=_make_unified_diff("value = 1\n", "value = 10\n", str(first)),
            ),
            FilePatch(
                file_path=str(second),
                original_hash=hash_bytes(b"value = 2\n"),
                patched_hash=hash_bytes(b"value = 20\n"),
                original_content="value = 2\n",
                patched_content="value = 20\n",
                unified_diff=_make_unified_diff("value = 2\n", "value = 20\n", str(second)),
            ),
        ],
        status=PatchStatus.VALIDATED,
    )
    real_replace = os.replace
    failed = False

    def fail_second_once(source_path: Any, destination_path: Any) -> None:
        nonlocal failed
        if Path(destination_path) == second and not failed:
            failed = True
            raise OSError("injected second-file failure")
        real_replace(source_path, destination_path)

    monkeypatch.setattr("repair.file_safety.os.replace", fail_second_once)
    gen = PatchGeneratorEngine(db_path=tmp_path / "patches.db", project_root=tmp_path)
    try:
        with pytest.raises(OSError, match="injected"):
            gen.apply_patch(generated)
    finally:
        gen.close()
    assert first.read_text(encoding="utf-8") == "value = 1\n"
    assert second.read_text(encoding="utf-8") == "value = 2\n"
    assert generated.status == PatchStatus.REJECTED


def test_snapshot_persistence_failure_prevents_mutation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, source, test_file = _project(tmp_path)
    original = source.read_text(encoding="utf-8")
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=root)
    incident_id = orch.create_incident("snapshot failure", "test")
    _advance(orch, incident_id, IncidentState.PATCH_GENERATED)
    plan = _plan(source, test_file, incident_id)
    monkeypatch.setattr(
        RollbackEngine,
        "_persist_snapshot",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("injected snapshot failure")),
    )
    try:
        result = orch._execute_approved_repair(
            incident_id,
            plan,
            _execution_result(incident_id),
            [str(test_file)],
            {"error_type": "ValueError", "error_message": "None", "related_function": "normalize"},
        )
    finally:
        orch.close()
    assert not result["success"]
    assert result["final_state"] == IncidentState.FAILED.value
    assert "applied" not in result["stages"]
    assert source.read_text(encoding="utf-8") == original


@pytest.mark.parametrize("verdict", [ValidationVerdict.PARTIAL, ValidationVerdict.INCONCLUSIVE])
def test_unverified_validation_rolls_back_and_never_succeeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verdict: ValidationVerdict,
) -> None:
    root, source, test_file = _project(tmp_path)
    original = source.read_text(encoding="utf-8")
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=root)
    incident_id = orch.create_incident("unverified repair", "test")
    _advance(orch, incident_id, IncidentState.PATCH_GENERATED)
    plan = _plan(source, test_file, incident_id)

    def unvalidated(*_args: Any, **_kwargs: Any) -> ValidationReport:
        return ValidationReport(verdict=verdict, tests_run=1, tests_passed=1)

    monkeypatch.setattr(ValidationEngine, "validate", unvalidated)
    try:
        result = orch._execute_approved_repair(
            incident_id,
            plan,
            _execution_result(incident_id),
            [str(test_file)],
            {"error_type": "ValueError", "error_message": "None", "related_function": "normalize"},
        )
    finally:
        orch.close()
    assert not result["success"], json.dumps(result, indent=2)
    assert result["final_state"] == IncidentState.ROLLED_BACK.value, json.dumps(result, indent=2)
    assert result["stages"]["rollback"]["verified"] is True
    assert source.read_text(encoding="utf-8") == original


def test_baseline_must_reproduce_failure_before_patch_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, source, test_file = _project(tmp_path)
    source.write_text(
        "def normalize(value):\n"
        "    if value is None:\n"
        "        raise ValueError('value must not be None')\n"
        "    return value.strip()\n",
        encoding="utf-8",
    )
    original = source.read_text(encoding="utf-8")
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=root)
    incident_id = orch.create_incident("non-reproduced failure", "test")
    _advance(orch, incident_id, IncidentState.PATCH_GENERATED)
    plan = _plan(source, test_file, incident_id)
    monkeypatch.setattr(
        PatchGeneratorEngine,
        "generate",
        lambda *_args, **_kwargs: pytest.fail("patch generated without a failing baseline"),
    )
    try:
        result = orch._execute_approved_repair(
            incident_id,
            plan,
            _execution_result(incident_id),
            [str(test_file)],
            {"error_type": "ValueError", "error_message": "None", "related_function": "normalize"},
        )
    finally:
        orch.close()
    assert not result["success"]
    assert result["stages"]["baseline"]["reproduced"] is False
    assert source.read_text(encoding="utf-8") == original


def test_failed_rollback_is_reported_as_recovery_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "app.py"
    original = "value = 1\n"
    source.write_bytes(original.encode("utf-8"))
    generated = _patch(source, original, "value = 2\n")
    engine = RollbackEngine(db_path=tmp_path / "rollback.db", project_root=tmp_path)
    snapshot = engine.create_snapshot(generated)
    source.write_bytes(b"value = 3\n")
    monkeypatch.setattr(
        "repair.rollback_engine.apply_transaction",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("injected restore failure")),
    )
    result = engine.rollback(snapshot, reason="controlled failure")
    persisted = engine.get_snapshot(snapshot.snapshot_id)
    engine.close()
    assert not result.success
    assert not result.verified
    assert persisted is not None and persisted.status.value == "recovery_failed"
    assert source.read_text(encoding="utf-8") == "value = 3\n"


def test_assisted_approval_requires_real_pending_transition(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_bytes(b"value = 1\n")
    plan = _plan(source, tmp_path / "tests" / "test_app.py")
    policy = RepairPolicyEngine(db_path=tmp_path / "policy.db", permission_level=PermissionLevel.ASSISTED)
    try:
        decision = policy.evaluate(plan)
        assert decision.decision.value == "require_approval"
        request = policy.create_approval_request(plan, decision)
        assert not policy.resolve_approval(request.approval_id, True, note="no actor")
        assert policy.resolve_approval(
            request.approval_id, True, note="reviewed", approver="reviewer@test"
        )
        assert not policy.resolve_approval(
            request.approval_id, True, note="duplicate", approver="reviewer@test"
        )
        assert not policy.resolve_approval("missing", True, approver="reviewer@test")
    finally:
        policy.close()


def test_approved_resume_replays_baseline_and_verifies_repair(tmp_path: Path) -> None:
    from repair.repair_planner import RepairPlanner

    root, source, test_file = _project(tmp_path)
    original = source.read_text(encoding="utf-8")
    db_path = tmp_path / "engineering.db"
    orch = EngineeringOrchestrator(db_path=db_path, project_root=root)
    incident_id = orch.create_incident("approved repair", "test")
    plan = _plan(source, test_file, incident_id)
    planner = RepairPlanner(db_path=db_path)
    planner.save_plan(plan)
    planner.close()
    policy = RepairPolicyEngine(db_path=db_path, permission_level=PermissionLevel.ASSISTED)
    decision = policy.evaluate(plan)
    request = policy.create_approval_request(plan, decision)
    assert policy.resolve_approval(
        request.approval_id, True, note="approved for controlled test", approver="reviewer@test"
    )
    policy.close()
    _advance(orch, incident_id, IncidentState.APPROVAL_REQUIRED)
    orch.conn.execute(
        "UPDATE engineering_incidents SET plan_id=?, approval_id=? WHERE incident_id=?",
        (plan.plan_id, request.approval_id, incident_id),
    )
    orch.conn.commit()
    orch._merge_incident_metadata(
        incident_id,
        "repair_context",
        {
            "test_files": [str(test_file)],
            "error_type": "ValueError",
            "error_message": "None input",
            "related_function": "normalize",
        },
    )
    try:
        result = orch.resume_approved_incident(incident_id, "reviewer@test")
        incident = orch.get_incident(incident_id)
        snapshot_engine = RollbackEngine(db_path=db_path, project_root=root)
        try:
            snapshot = snapshot_engine.get_snapshot(incident["snapshot_id"])
        finally:
            snapshot_engine.close()
    finally:
        orch.close()
    assert result["success"] is True, json.dumps(result, indent=2)
    assert result["final_state"] == IncidentState.RESOLVED.value, json.dumps(result, indent=2)
    assert result["stages"]["baseline"]["reproduced"] is True
    assert result["stages"]["validation"]["verdict"] == "passed"
    assert result["stages"]["validation"]["root_cause_addressed"] is True
    assert "if value is None:" in source.read_text(encoding="utf-8")
    assert source.read_text(encoding="utf-8") != original
    assert snapshot is not None and snapshot.status.value == "verified"


def test_report_persistence_failure_rolls_back_and_never_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, source, test_file = _project(tmp_path)
    original = source.read_bytes()
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=root)
    incident_id = orch.create_incident("report persistence failure", "test")
    _advance(orch, incident_id, IncidentState.PATCH_GENERATED)
    plan = _plan(source, test_file, incident_id)
    monkeypatch.setattr(
        orch,
        "_persist_repair_report",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("injected report failure")),
    )
    try:
        result = orch._execute_approved_repair(
            incident_id,
            plan,
            _execution_result(incident_id),
            [str(test_file)],
            {"error_type": "ValueError", "error_message": "None", "related_function": "normalize"},
        )
    finally:
        orch.close()
    assert not result["success"], json.dumps(result, indent=2)
    assert result["final_state"] == IncidentState.ROLLED_BACK.value, json.dumps(result, indent=2)
    assert result["stages"]["rollback"]["verified"] is True
    assert any("repair_report_persistence" in error for error in result["errors"])
    assert source.read_bytes() == original


def test_resolved_state_persistence_failure_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, source, test_file = _project(tmp_path)
    original = source.read_bytes()
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=root)
    incident_id = orch.create_incident("resolved state failure", "test")
    _advance(orch, incident_id, IncidentState.PATCH_GENERATED)
    plan = _plan(source, test_file, incident_id)
    real_transition = orch.transition_state

    def fail_resolved(_incident_id: str, state: IncidentState) -> bool:
        if state == IncidentState.RESOLVED:
            return False
        return real_transition(_incident_id, state)

    monkeypatch.setattr(orch, "transition_state", fail_resolved)
    try:
        result = orch._execute_approved_repair(
            incident_id,
            plan,
            _execution_result(incident_id),
            [str(test_file)],
            {"error_type": "ValueError", "error_message": "None", "related_function": "normalize"},
        )
    finally:
        orch.close()
    assert not result["success"], json.dumps(result, indent=2)
    assert result["final_state"] == IncidentState.ROLLED_BACK.value, json.dumps(result, indent=2)
    assert source.read_bytes() == original


def test_insufficient_evidence_plan_cannot_reach_patch_generation(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    original = "value = 1\n"
    source.write_bytes(original.encode("utf-8"))
    strategy = RepairStrategy(
        strategy_type=RepairStrategyType.UNKNOWN,
        affected_files=[str(source)],
    )
    plan = RepairPlan(
        root_cause_confidence=0.1,
        strategies=[strategy],
        recommended_strategy_id=strategy.strategy_id,
        affected_files=[str(source)],
        status=RepairStatus.INVESTIGATING,
        uncertainty_flags=["insufficient_evidence"],
    )
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=tmp_path)
    with patch("intelligence.pipeline.IntelligencePipeline") as intelligence, \
         patch("repair.repair_planner.RepairPlanner") as planner, \
         patch("repair.patch_generator_engine.PatchGeneratorEngine") as generator:
        intelligence.return_value.run.return_value = {
            "status": "completed",
            "evidence": [],
            "root_cause": {"confidence": 0.1, "top_hypothesis": "unknown"},
            "analysis_id": "analysis-1",
        }
        planner.return_value.plan.return_value = plan
        generator.return_value.generate.side_effect = AssertionError("unsafe patch generation")
        try:
            result = orch.run_full_pipeline(log_text="unknown", source="test")
        finally:
            orch.close()
    assert not result["success"]
    assert result["final_state"] == IncidentState.FAILED.value
    assert source.read_text(encoding="utf-8") == original
    generator.return_value.generate.assert_not_called()


def test_detected_incident_can_resume_without_creating_duplicate(tmp_path: Path) -> None:
    orch = EngineeringOrchestrator(db_path=tmp_path / "engineering.db", project_root=tmp_path)
    incident_id, created = orch.create_incident_from_detection(
        detection_id="obs-event-1",
        description="api.request_failed: status 500",
        source="observability:api",
        metadata={"observability_event": {"event_id": "obs-event-1"}},
        input_refs=["obs_events:obs-event-1"],
    )
    assert created
    try:
        with patch("intelligence.pipeline.IntelligencePipeline") as intelligence:
            intelligence.return_value.run.side_effect = RuntimeError("diagnostic unavailable")
            result = orch.run_full_pipeline(
                log_text="api.request_failed: status 500",
                source="observability:api",
                incident_id=incident_id,
            )
            incidents = orch.get_incidents()
            stages = orch.get_stages(incident_id)
    finally:
        orch.close()
    assert result["incident_id"] == incident_id
    assert result["final_state"] == IncidentState.FAILED.value
    assert result["errors"] == ["evidence: diagnostic unavailable"]
    assert len(incidents) == 1
    assert [stage["stage_name"] for stage in stages] == [
        "detection",
        "investigation_requested",
        "evidence_collection",
    ]
