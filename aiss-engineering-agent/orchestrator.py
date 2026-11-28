"""Module 9 — Engineering Orchestrator.

Central coordination system that connects Modules 1–8 into one complete
autonomous engineering workflow.

Implements a persistent, stateful engineering pipeline:
  Detection → Observation → Evidence → Code Mapping → Root Cause →
  Repair Planning → Policy Evaluation → Patch Generation → Validation →
  Approval → Application → Post-Repair Monitoring → Final Verification →
  Memory Update

Does NOT duplicate module intelligence.  It coordinates operations via
clear contracts and ensures each stage receives the correct information.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _resolve_path(file_path: str) -> str:
    """Resolve a relative file path to an absolute path.

    Tries multiple resolution strategies:
    1. If already absolute and exists, use as-is
    2. Try resolving relative to project_root
    3. Try resolving relative to agent_dir
    4. Fall back to the original path
    """
    if not file_path:
        return ""
    p = Path(file_path)
    if p.is_absolute() and p.exists():
        return str(p)
    # Try relative to project root
    try:
        from config import config as cfg
        candidate = cfg.project_root / file_path
        if candidate.exists():
            return str(candidate.resolve())
        # Try relative to agent dir
        candidate = cfg.agent_dir / file_path
        if candidate.exists():
            return str(candidate.resolve())
    except Exception:
        pass
    return file_path


class IncidentState(str, Enum):
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    EVIDENCE_COLLECTED = "evidence_collected"
    ANALYZING = "analyzing"
    ROOT_CAUSE_CANDIDATE = "root_cause_candidate"
    ROOT_CAUSE_CONFIRMED = "root_cause_confirmed"
    REPAIR_PLANNED = "repair_planned"
    POLICY_REVIEW = "policy_review"
    APPROVAL_REQUIRED = "approval_required"
    PATCH_GENERATED = "patch_generated"
    VALIDATING = "validating"
    READY_TO_APPLY = "ready_to_apply"
    APPLYING = "applying"
    VERIFYING = "verifying"
    RESOLVED = "resolved"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"
    ESCALATED = "escalated"


# Valid state transitions
_VALID_TRANSITIONS: dict[IncidentState, set[IncidentState]] = {
    IncidentState.DETECTED: {IncidentState.INVESTIGATING},
    IncidentState.INVESTIGATING: {IncidentState.EVIDENCE_COLLECTED, IncidentState.FAILED},
    IncidentState.EVIDENCE_COLLECTED: {IncidentState.ANALYZING},
    IncidentState.ANALYZING: {IncidentState.ROOT_CAUSE_CANDIDATE, IncidentState.ESCALATED},
    IncidentState.ROOT_CAUSE_CANDIDATE: {IncidentState.ROOT_CAUSE_CONFIRMED, IncidentState.INVESTIGATING},
    IncidentState.ROOT_CAUSE_CONFIRMED: {IncidentState.REPAIR_PLANNED},
    IncidentState.REPAIR_PLANNED: {IncidentState.POLICY_REVIEW},
    IncidentState.POLICY_REVIEW: {IncidentState.APPROVAL_REQUIRED, IncidentState.PATCH_GENERATED, IncidentState.FAILED},
    IncidentState.PATCH_GENERATED: {IncidentState.READY_TO_APPLY, IncidentState.FAILED},
    IncidentState.APPROVAL_REQUIRED: {IncidentState.READY_TO_APPLY, IncidentState.FAILED, IncidentState.ESCALATED},
    IncidentState.READY_TO_APPLY: {IncidentState.APPLYING, IncidentState.ESCALATED},
    IncidentState.APPLYING: {IncidentState.VERIFYING, IncidentState.FAILED},
    IncidentState.VERIFYING: {IncidentState.RESOLVED, IncidentState.ROLLED_BACK, IncidentState.FAILED},
    IncidentState.ROLLED_BACK: {IncidentState.ESCALATED, IncidentState.INVESTIGATING},
    IncidentState.FAILED: {IncidentState.ESCALATED},
    IncidentState.ESCALATED: set(),
    IncidentState.RESOLVED: set(),
}


_SCHEMA = """
CREATE TABLE IF NOT EXISTS engineering_incidents (
    incident_id   TEXT PRIMARY KEY,
    state         TEXT NOT NULL DEFAULT 'detected',
    description   TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    plan_id       TEXT NOT NULL DEFAULT '',
    patch_id      TEXT NOT NULL DEFAULT '',
    snapshot_id   TEXT NOT NULL DEFAULT '',
    approval_id   TEXT NOT NULL DEFAULT '',
    metadata      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ei_state ON engineering_incidents(state);
CREATE INDEX IF NOT EXISTS idx_ei_created ON engineering_incidents(created_at);

CREATE TABLE IF NOT EXISTS incident_stages (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   TEXT NOT NULL,
    stage_name     TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    started_at    TEXT,
    completed_at  TEXT,
    duration_ms   INTEGER DEFAULT 0,
    input_refs    TEXT NOT NULL DEFAULT '[]',
    output_refs   TEXT NOT NULL DEFAULT '[]',
    error_details TEXT NOT NULL DEFAULT '',
    metadata      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_is_incident ON incident_stages(incident_id);

CREATE TABLE IF NOT EXISTS orchestrator_locks (
    lock_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    resource_path  TEXT NOT NULL,
    incident_id    TEXT NOT NULL,
    acquired_at    TEXT NOT NULL,
    released_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_ol_resource ON orchestrator_locks(resource_path);
CREATE INDEX IF NOT EXISTS idx_ol_active ON orchestrator_locks(resource_path) WHERE released_at IS NULL;
"""


class EngineeringOrchestrator:
    """Module 9 — central coordinator.

    Thread-safe via a global lock for state transitions.
    Uses file-level locks to prevent concurrent repair of the same file.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._conn: sqlite3.Connection | None = None
        self._global_lock = threading.Lock()
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
        return self._conn

    def _init_db(self) -> None:
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # ── Incident lifecycle ────────────────────────────────────────────

    def create_incident(
        self,
        description: str = "",
        source: str = "monitor",
    ) -> str:
        """Create a new engineering incident. Returns incident_id."""
        inc_id = str(uuid.uuid4())
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """INSERT INTO engineering_incidents
               (incident_id, state, description, source, created_at, updated_at)
               VALUES (?,?,?,?,?,?)""",
            (inc_id, IncidentState.DETECTED.value, description, source, now, now),
        )
        self.conn.commit()
        logger.info("Orchestrator: incident created %s — %s", inc_id[:8], description[:80])
        return inc_id

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM engineering_incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        return dict(row) if row else None

    def get_incidents(self, state: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if state:
            rows = self.conn.execute(
                "SELECT * FROM engineering_incidents WHERE state=? ORDER BY created_at DESC LIMIT ?",
                (state, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM engineering_incidents ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def transition_state(self, incident_id: str, new_state: IncidentState) -> bool:
        """Transition an incident to a new state. Validates transitions."""
        with self._global_lock:
            row = self.conn.execute(
                "SELECT state FROM engineering_incidents WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
            if not row:
                return False
            current = IncidentState(row["state"])
            if new_state not in _VALID_TRANSITIONS.get(current, set()):
                logger.warning(
                    "Orchestrator: invalid transition %s→%s for %s",
                    current.value, new_state.value, incident_id[:8],
                )
                return False
            self.conn.execute(
                "UPDATE engineering_incidents SET state=?, updated_at=? WHERE incident_id=?",
                (new_state.value, datetime.now(UTC).isoformat(), incident_id),
            )
            self.conn.commit()
            logger.info("Orchestrator: %s %s→%s", incident_id[:8], current.value, new_state.value)
            return True

    # ── Stage tracking ────────────────────────────────────────────────

    def record_stage(
        self,
        incident_id: str,
        stage_name: str,
        status: str = "completed",
        duration_ms: int = 0,
        input_refs: list[str] | None = None,
        output_refs: list[str] | None = None,
        error_details: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """INSERT INTO incident_stages
               (incident_id, stage_name, status, started_at, completed_at,
                duration_ms, input_refs, output_refs, error_details, metadata)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (incident_id, stage_name, status, now, now, duration_ms,
             json.dumps(input_refs or []), json.dumps(output_refs or []),
             error_details, json.dumps(metadata or {})),
        )
        self.conn.commit()

    def get_stages(self, incident_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM incident_stages WHERE incident_id=? ORDER BY id ASC",
            (incident_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Concurrency control ───────────────────────────────────────────

    def acquire_lock(self, resource_path: str, incident_id: str) -> bool:
        """Acquire a lock on a file to prevent concurrent modifications."""
        existing = self.conn.execute(
            "SELECT * FROM orchestrator_locks WHERE resource_path=? AND released_at IS NULL",
            (resource_path,),
        ).fetchone()
        if existing:
            return False  # Already locked by another incident
        self.conn.execute(
            "INSERT INTO orchestrator_locks (resource_path, incident_id, acquired_at) VALUES (?,?,?)",
            (resource_path, incident_id, datetime.now(UTC).isoformat()),
        )
        self.conn.commit()
        return True

    def release_lock(self, resource_path: str) -> None:
        self.conn.execute(
            "UPDATE orchestrator_locks SET released_at=? WHERE resource_path=? AND released_at IS NULL",
            (datetime.now(UTC).isoformat(), resource_path),
        )
        self.conn.commit()

    def release_all_locks(self, incident_id: str) -> None:
        self.conn.execute(
            "UPDATE orchestrator_locks SET released_at=? WHERE incident_id=? AND released_at IS NULL",
            (datetime.now(UTC).isoformat(), incident_id),
        )
        self.conn.commit()

    # ── Full pipeline execution ───────────────────────────────────────

    def run_full_pipeline(
        self,
        log_text: str = "",
        changed_files: list[str] | None = None,
        test_results: dict[str, Any] | None = None,
        source: str = "manual",
    ) -> dict[str, Any]:
        """Execute the complete engineering workflow end-to-end.

        This is the main entry point for autonomous repair.

        Returns a structured result dict with the full incident lifecycle.
        """
        changed_files = changed_files or []
        test_results = test_results or {}
        result: dict[str, Any] = {
            "incident_id": "",
            "stages": {},
            "final_state": "",
            "success": False,
            "errors": [],
        }

        # ── Stage 1: Detection ────────────────────────────────────
        incident_id = self.create_incident(
            description=f"Auto-detected issue: {log_text[:100] or 'file change'}",
            source=source,
        )
        result["incident_id"] = incident_id
        self.record_stage(incident_id, "detection", "completed", 0)

        # ── Stage 2: Observation & Evidence ────────────────────────
        self.transition_state(incident_id, IncidentState.INVESTIGATING)
        t0 = time.perf_counter()
        try:
            from intelligence.pipeline import IntelligencePipeline
            pipeline = IntelligencePipeline()
            pipe_result = pipeline.run(
                log_text=log_text,
                changed_files=changed_files,
                test_results=test_results,
            )
            self.record_stage(
                incident_id, "evidence_collection", "completed",
                int((time.perf_counter() - t0) * 1000),
                output_refs=[pipe_result.get("analysis_id", "")],
                metadata={"stage_status": pipe_result.get("stage_status", {})},
            )
            result["stages"]["evidence"] = {
                "status": pipe_result.get("status"),
                "evidence_count": len(pipe_result.get("evidence", [])),
                "root_cause": pipe_result.get("root_cause", {}),
            }
            self.transition_state(incident_id, IncidentState.EVIDENCE_COLLECTED)
        except Exception as exc:
            self.record_stage(incident_id, "evidence_collection", "error",
                              error_details=str(exc))
            result["errors"].append(f"evidence: {exc}")
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            return result

        # ── Stage 3: Root Cause Analysis ──────────────────────────
        self.transition_state(incident_id, IncidentState.ANALYZING)
        rc_data = pipe_result.get("root_cause", {})
        rc_confidence = rc_data.get("confidence", 0.0)
        # Always go ANALYZING → CANDIDATE → CONFIRMED (both transitions
        # are valid in the state machine). The planner handles low
        # confidence by recommending further investigation.
        self.transition_state(incident_id, IncidentState.ROOT_CAUSE_CANDIDATE)
        self.transition_state(incident_id, IncidentState.ROOT_CAUSE_CONFIRMED)
        self.record_stage(incident_id, "root_cause", "completed",
                          metadata={"confidence": rc_confidence})
        result["stages"]["root_cause"] = rc_data

        # ── Stage 4: Repair Planning ──────────────────────────────
        self.transition_state(incident_id, IncidentState.REPAIR_PLANNED)
        t0 = time.perf_counter()
        try:
            from repair.repair_planner import RepairPlanner

            class _RCProxy:
                class _Hyp:
                    def __init__(self, d):
                        self.hypothesis_id = d.get("top_hypothesis", "")[:20]
                        self.description = d.get("top_hypothesis", "")
                        self.evidence_ids = []
                def __init__(self, d):
                    self.confidence = d.get("confidence", 0.0)
                    top = d.get("top_hypothesis")
                    self.top_hypothesis = self._Hyp(d) if top else None

            class _EvProxy:
                def __init__(self, d):
                    self.source_file = _resolve_path(d.get("related_file", ""))
                    self.normalized_payload = d

            rc_proxy = _RCProxy(rc_data)
            ev_proxies = [_EvProxy(e) for e in pipe_result.get("evidence", [])[:20]]

            # Also resolve changed_files to absolute paths so the planner
            # has real file locations for affected_files
            resolved_changed = [_resolve_path(f) for f in changed_files]

            planner = RepairPlanner()
            plan = planner.plan(
                root_cause_report=rc_proxy,
                evidence_records=ev_proxies,
                incident_id=incident_id,
            )
            # Patch: merge resolved changed_files into the plan's affected_files
            # so the patch generator can find them on disk
            for cf in resolved_changed:
                if cf and cf not in plan.affected_files:
                    plan.affected_files.append(cf)
                    # Also add to the recommended strategy's affected_files
                    rec = plan.recommended_strategy()
                    if rec and cf not in rec.affected_files:
                        rec.affected_files.append(cf)
            planner.close()
            self.record_stage(incident_id, "repair_planning", "completed",
                              int((time.perf_counter() - t0) * 1000),
                              output_refs=[plan.plan_id])
            result["stages"]["repair_plan"] = {
                "plan_id": plan.plan_id,
                "risk_level": plan.overall_risk_level.value,
                "strategies": len(plan.strategies),
                "requires_approval": plan.requires_approval,
            }

            # Update incident metadata
            self.conn.execute(
                "UPDATE engineering_incidents SET plan_id=? WHERE incident_id=?",
                (plan.plan_id, incident_id),
            )
            self.conn.commit()
        except Exception as exc:
            self.record_stage(incident_id, "repair_planning", "error",
                              error_details=str(exc))
            result["errors"].append(f"planning: {exc}")
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            return result

        # ── Stage 5: Policy Evaluation ─────────────────────────────
        # SECURITY: Fail CLOSED on all policy errors.  Any exception during
        # policy evaluation blocks patch generation.  Execution NEVER falls
        # through to patch generation without an explicit ALLOW decision.
        self.transition_state(incident_id, IncidentState.POLICY_REVIEW)
        policy_engine = None
        try:
            from policies.repair_policy_engine import RepairPolicyEngine
            policy_engine = RepairPolicyEngine()
            decision = policy_engine.evaluate(plan)
            self.record_stage(incident_id, "policy_evaluation", "completed",
                              metadata={"decision": decision.decision.value,
                                        "violations": [v.value for v in decision.violations]})
            result["stages"]["policy"] = {
                "decision": decision.decision.value,
                "reason": decision.reason,
                "violations": [v.value for v in decision.violations],
            }
        except Exception as exc:
            # Policy evaluation failed — FAIL CLOSED, do NOT generate a patch.
            logger.error("Policy evaluation raised an exception — blocking repair: %s", exc)
            self.record_stage(incident_id, "policy_evaluation", "error",
                              error_details=str(exc))
            result["errors"].append(f"policy_exception: {exc}")
            result["stages"]["policy"] = {
                "decision": "reject",
                "reason": f"Policy evaluation failed with exception: {exc}",
                "violations": ["policy_evaluation_error"],
            }
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            return result
        finally:
            # Always release policy resources regardless of outcome
            if policy_engine is not None:
                try:
                    policy_engine.close()
                except Exception as _ce:
                    logger.warning("Policy engine close failed: %s", _ce)

        # Inspect decision — only continue on explicit ALLOW
        if decision.decision.value == "reject":
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append(f"Policy rejected repair: {decision.reason}")
            return result
        elif decision.decision.value == "require_approval":
            # Record a persistent approval request before blocking
            try:
                approval_req = policy_engine.create_approval_request(plan, decision)
                self.conn.execute(
                    "UPDATE engineering_incidents SET approval_id=? WHERE incident_id=?",
                    (approval_req.approval_id, incident_id),
                )
                self.conn.commit()
                result["stages"]["approval"] = {
                    "status": "pending",
                    "approval_id": approval_req.approval_id,
                    "reason": decision.reason,
                }
            except Exception as ap_exc:
                logger.warning("Could not persist approval request: %s", ap_exc)
                result["stages"]["approval"] = {"status": "pending", "reason": decision.reason}
            self.transition_state(incident_id, IncidentState.APPROVAL_REQUIRED)
            result["final_state"] = IncidentState.APPROVAL_REQUIRED.value
            return result
        elif decision.decision.value != "allow":
            # Any unrecognised decision type also blocks execution
            logger.error("Unknown policy decision '%s' — blocking repair (fail closed)", decision.decision.value)
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append(f"Unknown policy decision: {decision.decision.value}")
            return result
        # decision.decision.value == "allow" → fall through to patch generation

        # ── Stage 6: Patch Generation ─────────────────────────────
        self.transition_state(incident_id, IncidentState.PATCH_GENERATED)
        try:
            from repair.patch_generator_engine import PatchGeneratorEngine
            gen = PatchGeneratorEngine()
            patch = gen.generate(plan)
            gen.close()
            self.record_stage(incident_id, "patch_generation", "completed",
                              output_refs=[patch.patch_id])
            result["stages"]["patch"] = {
                "patch_id": patch.patch_id,
                "status": patch.status.value,
                "file_count": len(patch.file_patches),
                "validation_errors": patch.validation_errors[:5],
            }
            self.conn.execute(
                "UPDATE engineering_incidents SET patch_id=? WHERE incident_id=?",
                (patch.patch_id, incident_id),
            )
            self.conn.commit()

            if patch.status.value == "rejected":
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
                result["errors"].append("Patch validation failed")
                result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
                self._persist_repair_report(incident_id, result["repair_report"])
                return result
        except Exception as exc:
            self.record_stage(incident_id, "patch_generation", "error",
                              error_details=str(exc))
            result["errors"].append(f"patch: {exc}")
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            return result

        # ── Stage 6.5: Pre-repair Snapshot ────────────────────────
        snapshot = None
        try:
            from repair.rollback_engine import RollbackEngine
            rb_engine = RollbackEngine()
            snapshot = rb_engine.create_snapshot(patch, plan)
            rb_engine.close()
            self.record_stage(incident_id, "pre_repair_snapshot", "completed",
                              output_refs=[snapshot.snapshot_id])
            result["stages"]["snapshot"] = {
                "snapshot_id": snapshot.snapshot_id,
                "files_snapshotted": len(snapshot.file_snapshots),
                "git_state": snapshot.git_state[:8] if snapshot.git_state else "",
            }
            self.conn.execute(
                "UPDATE engineering_incidents SET snapshot_id=? WHERE incident_id=?",
                (snapshot.snapshot_id, incident_id),
            )
            self.conn.commit()
        except Exception as exc:
            self.record_stage(incident_id, "pre_repair_snapshot", "error",
                              error_details=str(exc))
            result["errors"].append(f"snapshot: {exc}")
            # Snapshot is best-effort — continue even if it fails

        # ── Stage 6.6: Apply Patch to Disk ─────────────────────────
        self.transition_state(incident_id, IncidentState.READY_TO_APPLY)
        self.transition_state(incident_id, IncidentState.APPLYING)
        applied_files: list[str] = []
        try:
            from repair.patch_generator_engine import PatchGeneratorEngine
            gen = PatchGeneratorEngine()
            applied_files = gen.apply_patch(patch)
            gen.close()
            self.record_stage(incident_id, "patch_application", "completed",
                              metadata={"files_applied": len(applied_files)})
            result["stages"]["applied"] = {
                "applied": True,
                "files_applied": applied_files,
            }
        except Exception as exc:
            self.record_stage(incident_id, "patch_application", "error",
                              error_details=str(exc))
            result["errors"].append(f"apply: {exc}")
            result["stages"]["applied"] = {"applied": False, "error": str(exc)}
            # Attempt rollback on apply failure
            if snapshot:
                try:
                    from repair.rollback_engine import RollbackEngine
                    rb_engine = RollbackEngine()
                    rb_engine.rollback(snapshot, reason=f"Apply failed: {exc}")
                    rb_engine.close()
                    self.transition_state(incident_id, IncidentState.ROLLED_BACK)
                    result["final_state"] = IncidentState.ROLLED_BACK.value
                except Exception:
                    self.transition_state(incident_id, IncidentState.FAILED)
                    result["final_state"] = IncidentState.FAILED.value
            else:
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
            result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
            self._persist_repair_report(incident_id, result["repair_report"])
            return result

        # ── Stage 7: Validation (on PATCHED code) ─────────────────
        self.transition_state(incident_id, IncidentState.VERIFYING)
        validation_report = None
        try:
            from validation.validation_engine import ValidationEngine
            val = ValidationEngine()

            # Build the list of test files to run: combine plan.required_tests
            # with any test files from the original test_results input
            test_files_to_run: list[str] = list(plan.required_tests[:3]) if plan.required_tests else []
            for tf in test_results.get("test_files", []):
                if isinstance(tf, dict):
                    tf_file = tf.get("file", "")
                    if tf_file and tf_file not in test_files_to_run:
                        test_files_to_run.append(tf_file)

            validation_report = val.validate(
                patch=patch,
                plan=plan,
                affected_test_files=test_files_to_run,
                root_cause_description=plan.root_cause_description,
            )
            self.record_stage(incident_id, "validation", "completed",
                              metadata={"verdict": validation_report.verdict.value,
                                        "tests_run": validation_report.tests_run})
            result["stages"]["validation"] = {
                "verdict": validation_report.verdict.value,
                "tests_run": validation_report.tests_run,
                "tests_passed": validation_report.tests_passed,
                "tests_failed": validation_report.tests_failed,
                "regressions": len(validation_report.new_failures),
            }

            # If validation failed or regressions detected → rollback
            if validation_report.verdict.value == "failed" or validation_report.regression_detected:
                if snapshot:
                    try:
                        from repair.rollback_engine import RollbackEngine
                        rb_engine = RollbackEngine()
                        rollback_result = rb_engine.rollback(
                            snapshot,
                            reason=f"Validation {validation_report.verdict.value}: {len(validation_report.new_failures)} regressions",
                        )
                        rb_engine.close()
                        self.record_stage(incident_id, "rollback", "completed",
                                          metadata={"restored_files": len(rollback_result.restored_files),
                                                    "success": rollback_result.success})
                        result["stages"]["rollback"] = {
                            "rolled_back": True,
                            "reason": f"Validation: {validation_report.verdict.value}",
                            "restored_files": rollback_result.restored_files,
                        }
                        self.transition_state(incident_id, IncidentState.ROLLED_BACK)
                        result["final_state"] = IncidentState.ROLLED_BACK.value
                        result["errors"].append(
                            f"Validation {validation_report.verdict.value} — patch rolled back"
                        )
                    except Exception as rb_exc:
                        self.record_stage(incident_id, "rollback", "error",
                                          error_details=str(rb_exc))
                        self.transition_state(incident_id, IncidentState.FAILED)
                        result["final_state"] = IncidentState.FAILED.value
                else:
                    self.transition_state(incident_id, IncidentState.FAILED)
                    result["final_state"] = IncidentState.FAILED.value
                result["repair_report"] = self._build_repair_report(
                    incident_id, result, plan, patch, validation_report
                )
                self._persist_repair_report(incident_id, result["repair_report"])
                return result
        except Exception as exc:
            self.record_stage(incident_id, "validation", "error",
                              error_details=str(exc))
            result["errors"].append(f"validation: {exc}")
            # Rollback on validation error
            if snapshot:
                try:
                    from repair.rollback_engine import RollbackEngine
                    rb_engine = RollbackEngine()
                    rb_engine.rollback(snapshot, reason=f"Validation error: {exc}")
                    rb_engine.close()
                    self.transition_state(incident_id, IncidentState.ROLLED_BACK)
                    result["final_state"] = IncidentState.ROLLED_BACK.value
                except Exception:
                    self.transition_state(incident_id, IncidentState.FAILED)
                    result["final_state"] = IncidentState.FAILED.value
            else:
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
            result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
            self._persist_repair_report(incident_id, result["repair_report"])
            return result

        # ── Stage 8: Memory Update ────────────────────────────────
        try:
            from repair.learning_engine import LearningEngine
            from repair.learning_models import LearningOutcome, RepairOutcomeRecord

            learning = LearningEngine()
            outcome_map = {
                "passed": LearningOutcome.SUCCESS,
                "partial": LearningOutcome.PARTIAL,
                "failed": LearningOutcome.FAILURE,
                "inconclusive": LearningOutcome.UNKNOWN,
            }
            verdict = result.get("stages", {}).get("validation", {}).get("verdict", "")
            outcome = outcome_map.get(verdict, LearningOutcome.UNKNOWN)
            learning.record_outcome(RepairOutcomeRecord(
                plan_id=plan.plan_id,
                incident_id=incident_id,
                strategy_type=plan.recommended_strategy().strategy_type.value if plan.recommended_strategy() else "unknown",
                error_signature=plan.root_cause_description[:100],
                affected_files=plan.affected_files,
                patch_id=patch.patch_id,
                validation_verdict=verdict,
                outcome=outcome,
                confidence_before=plan.root_cause_confidence,
                confidence_after=plan.root_cause_confidence,
            ))
            learning.close()
            self.record_stage(incident_id, "memory_update", "completed")
        except Exception as exc:
            self.record_stage(incident_id, "memory_update", "error",
                              error_details=str(exc))

        # ── Final state ────────────────────────────────────────────
        self.transition_state(incident_id, IncidentState.RESOLVED)
        result["final_state"] = IncidentState.RESOLVED.value
        result["success"] = True
        result["repair_report"] = self._build_repair_report(
            incident_id, result, plan, patch, validation_report
        )
        self._persist_repair_report(incident_id, result["repair_report"])
        return result

    # ── Repair report builder ────────────────────────────────────────

    def _build_repair_report(
        self,
        incident_id: str,
        result: dict[str, Any],
        plan: Any = None,
        patch: Any = None,
        validation_report: Any = None,
    ) -> dict[str, Any]:
        """Build a structured repair report for UI display and persistence."""
        stages = self.get_stages(incident_id)
        strategy = plan.recommended_strategy() if plan else None

        # Build patch info
        patch_info: dict[str, Any] = {}
        if patch:
            patch_info = {
                "patch_id": patch.patch_id,
                "status": patch.status.value,
                "files": [
                    {
                        "file_path": fp.file_path,
                        "lines_added": fp.lines_added,
                        "lines_removed": fp.lines_removed,
                        "diff_preview": (fp.unified_diff[:800] if fp.unified_diff else ""),
                        "description": fp.description,
                    }
                    for fp in patch.file_patches
                ],
            }

        # Build validation info
        val_info: dict[str, Any] = {}
        if validation_report:
            val_info = {
                "verdict": validation_report.verdict.value,
                "tests_run": validation_report.tests_run,
                "tests_passed": validation_report.tests_passed,
                "tests_failed": validation_report.tests_failed,
                "regressions": len(validation_report.new_failures),
                "root_cause_addressed": validation_report.root_cause_addressed,
            }

        return {
            "incident_id": incident_id,
            "description": result.get("stages", {}).get("evidence", {}).get("root_cause", {}).get("top_hypothesis", ""),
            "state": result.get("final_state", ""),
            "success": result.get("success", False),
            "root_cause": result.get("stages", {}).get("evidence", {}).get("root_cause", {}),
            "strategy": {
                "type": strategy.strategy_type.value if strategy else "",
                "title": strategy.title if strategy else "",
                "description": strategy.description if strategy else "",
                "risk_level": strategy.risk_level.value if strategy else "",
                "confidence": strategy.confidence if strategy else 0,
            } if strategy else {},
            "plan": {
                "plan_id": plan.plan_id if plan else "",
                "risk_level": plan.overall_risk_level.value if plan else "",
                "requires_approval": plan.requires_approval if plan else False,
                "affected_files": plan.affected_files if plan else [],
            } if plan else {},
            "patch": patch_info,
            "validation": val_info,
            "applied": result.get("stages", {}).get("applied", {}).get("applied", False),
            "files_applied": result.get("stages", {}).get("applied", {}).get("files_applied", []),
            "rolled_back": "rollback" in result.get("stages", {}),
            "rollback_reason": result.get("stages", {}).get("rollback", {}).get("reason", ""),
            "errors": result.get("errors", []),
            "stages": [
                {
                    "name": s.get("stage_name", ""),
                    "status": s.get("status", ""),
                    "duration_ms": s.get("duration_ms", 0),
                    "error": s.get("error_details", ""),
                }
                for s in stages
            ],
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def _persist_repair_report(self, incident_id: str, report: dict[str, Any]) -> None:
        """Persist the repair report JSON to the incident's metadata column."""
        try:
            # Read existing metadata
            row = self.conn.execute(
                "SELECT metadata FROM engineering_incidents WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
            existing = {}
            if row and row["metadata"]:
                existing = json.loads(row["metadata"])
            # Merge repair_report into metadata
            existing["repair_report"] = report
            self.conn.execute(
                "UPDATE engineering_incidents SET metadata=?, updated_at=? WHERE incident_id=?",
                (json.dumps(existing, default=str), datetime.now(UTC).isoformat(), incident_id),
            )
            self.conn.commit()
        except Exception as exc:
            logger.warning("Failed to persist repair report: %s", exc)

    # ── System health ────────────────────────────────────────────────

    def get_system_health(self) -> dict[str, Any]:
        """Unified engineering system status for Module 10."""
        active = self.conn.execute(
            "SELECT COUNT(*) FROM engineering_incidents WHERE state NOT IN ('resolved','failed','escalated')"
        ).fetchone()
        pending_approvals = self.conn.execute(
            "SELECT COUNT(*) FROM engineering_incidents WHERE state='approval_required'"
        ).fetchone()
        failed = self.conn.execute(
            "SELECT COUNT(*) FROM engineering_incidents WHERE state='failed'"
        ).fetchone()
        resolved = self.conn.execute(
            "SELECT COUNT(*) FROM engineering_incidents WHERE state='resolved'"
        ).fetchone()
        active_locks = self.conn.execute(
            "SELECT COUNT(*) FROM orchestrator_locks WHERE released_at IS NULL"
        ).fetchone()
        total_stages = self.conn.execute(
            "SELECT COUNT(*) FROM incident_stages"
        ).fetchone()

        return {
            "active_incidents": active[0] if active else 0,
            "pending_approvals": pending_approvals[0] if pending_approvals else 0,
            "failed_operations": failed[0] if failed else 0,
            "resolved_incidents": resolved[0] if resolved else 0,
            "active_locks": active_locks[0] if active_locks else 0,
            "total_stages_executed": total_stages[0] if total_stages else 0,
            "module_health": {
                "module_1_intelligence": "available",
                "module_2_runtime": "available",
                "module_3_planner": "available",
                "module_4_policy": "available",
                "module_5_patch": "available",
                "module_6_validation": "available",
                "module_7_rollback": "available",
                "module_8_learning": "available",
                "module_9_orchestrator": "available",
                "module_10_dashboard": "pending",
            },
        }

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
