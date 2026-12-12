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

from repair.file_safety import canonical_target

logger = logging.getLogger(__name__)


def _resolve_path(file_path: str, project_root: Path | None = None) -> str:
    """Resolve a relative file path without allowing arbitrary fallback roots."""
    if not file_path:
        return ""
    supplied = Path(file_path)
    if supplied.is_absolute():
        return str(supplied)
    if project_root is not None:
        return str((project_root / supplied).resolve(strict=False))
    from config import config as cfg
    return str((cfg.project_root / supplied).resolve(strict=False))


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
    IncidentState.APPROVAL_REQUIRED: {IncidentState.READY_TO_APPLY, IncidentState.PATCH_GENERATED, IncidentState.FAILED, IncidentState.ESCALATED},
    IncidentState.READY_TO_APPLY: {IncidentState.APPLYING, IncidentState.ESCALATED, IncidentState.FAILED},
    IncidentState.APPLYING: {IncidentState.VERIFYING, IncidentState.ROLLED_BACK, IncidentState.FAILED},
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

CREATE TABLE IF NOT EXISTS incident_detections (
    detection_id  TEXT PRIMARY KEY,
    incident_id   TEXT NOT NULL UNIQUE,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_id_incident ON incident_detections(incident_id);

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

    def __init__(self, db_path: Path | None = None, project_root: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._project_root = project_root or cfg.project_root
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

    def create_incident_from_detection(
        self,
        *,
        detection_id: str,
        description: str,
        source: str,
        metadata: dict[str, Any],
        input_refs: list[str] | None = None,
    ) -> tuple[str, bool]:
        if not detection_id.strip():
            raise ValueError("A detection identity is required")
        with self._global_lock:
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                existing = self.conn.execute(
                    "SELECT incident_id FROM incident_detections WHERE detection_id=?",
                    (detection_id,),
                ).fetchone()
                if existing:
                    self.conn.rollback()
                    return str(existing["incident_id"]), False
                incident_id = str(uuid.uuid4())
                now = datetime.now(UTC).isoformat()
                self.conn.execute(
                    """INSERT INTO engineering_incidents
                       (incident_id, state, description, source, created_at, updated_at, metadata)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        incident_id,
                        IncidentState.DETECTED.value,
                        description,
                        source,
                        now,
                        now,
                        json.dumps(metadata, default=str),
                    ),
                )
                self.conn.execute(
                    "INSERT INTO incident_detections (detection_id, incident_id, created_at) VALUES (?,?,?)",
                    (detection_id, incident_id, now),
                )
                self.conn.execute(
                    """INSERT INTO incident_stages
                       (incident_id, stage_name, status, started_at, completed_at,
                        duration_ms, input_refs, output_refs, error_details, metadata)
                       VALUES (?, 'detection', 'completed', ?, ?, 0, ?, ?, '', ?)""",
                    (
                        incident_id,
                        now,
                        now,
                        json.dumps(input_refs or []),
                        json.dumps([f"engineering_incidents:{incident_id}"]),
                        json.dumps({"detection_id": detection_id}),
                    ),
                )
                self.conn.commit()
                return incident_id, True
            except Exception:
                self.conn.rollback()
                raise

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

    def _merge_incident_metadata(self, incident_id: str, key: str, value: Any) -> None:
        row = self.conn.execute(
            "SELECT metadata FROM engineering_incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        if not row:
            raise ValueError(f"Incident not found: {incident_id}")
        metadata = json.loads(row["metadata"] or "{}")
        metadata[key] = value
        self.conn.execute(
            "UPDATE engineering_incidents SET metadata=?, updated_at=? WHERE incident_id=?",
            (json.dumps(metadata, default=str), datetime.now(UTC).isoformat(), incident_id),
        )
        self.conn.commit()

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
        """Acquire one canonical file lock."""
        return self.acquire_locks([resource_path], incident_id)

    def acquire_locks(self, resource_paths: list[str], incident_id: str) -> bool:
        """Atomically acquire all requested locks or none of them."""
        try:
            paths = list(dict.fromkeys(
                str(canonical_target(self._project_root, path)) for path in resource_paths
            ))
        except ValueError:
            return False
        if not paths:
            return False
        with self._global_lock:
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                for path in paths:
                    existing = self.conn.execute(
                        "SELECT incident_id FROM orchestrator_locks "
                        "WHERE resource_path=? AND released_at IS NULL",
                        (path,),
                    ).fetchone()
                    if existing:
                        self.conn.rollback()
                        return False
                    self.conn.execute(
                        "INSERT INTO orchestrator_locks (resource_path, incident_id, acquired_at) "
                        "VALUES (?,?,?)",
                        (path, incident_id, datetime.now(UTC).isoformat()),
                    )
                self.conn.commit()
                return True
            except Exception:
                self.conn.rollback()
                raise

    def release_lock(self, resource_path: str) -> None:
        try:
            path = str(canonical_target(self._project_root, resource_path))
        except ValueError:
            return
        self.conn.execute(
            "UPDATE orchestrator_locks SET released_at=? WHERE resource_path=? AND released_at IS NULL",
            (datetime.now(UTC).isoformat(), path),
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
        incident_id: str = "",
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
        if incident_id:
            existing = self.get_incident(incident_id)
            if not existing or existing["state"] != IncidentState.DETECTED.value:
                result["incident_id"] = incident_id
                result["final_state"] = existing["state"] if existing else IncidentState.FAILED.value
                result["errors"].append("Incident is missing or is not awaiting investigation")
                return result
            result["incident_id"] = incident_id
            self.record_stage(
                incident_id,
                "investigation_requested",
                "completed",
                metadata={"source": source},
            )
        else:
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
                    self.source_file = _resolve_path(d.get("related_file", ""), self._project_root)
                    self.normalized_payload = d

            rc_proxy = _RCProxy(rc_data)
            ev_proxies = [_EvProxy(e) for e in pipe_result.get("evidence", [])[:20]]

            planner = RepairPlanner(db_path=self._db_path)
            plan = planner.plan(
                root_cause_report=rc_proxy,
                evidence_records=ev_proxies,
                incident_id=incident_id,
            )
            planner.close()
            test_files: list[str] = []
            for test_file in plan.required_tests:
                if isinstance(test_file, str) and test_file and test_file not in test_files:
                    test_files.append(test_file)
            for supplied in test_results.get("test_files", []):
                test_file = supplied.get("file", "") if isinstance(supplied, dict) else ""
                if test_file and test_file not in test_files:
                    test_files.append(test_file)
            first_evidence = pipe_result.get("evidence", [{}])[0] if pipe_result.get("evidence") else {}
            repair_context = {
                "test_files": test_files,
                "error_type": first_evidence.get("error_type", ""),
                "error_message": first_evidence.get("error_message", ""),
                "related_function": first_evidence.get("related_function", ""),
            }
            self._merge_incident_metadata(incident_id, "repair_context", repair_context)
            self.record_stage(incident_id, "repair_planning", "completed",
                              int((time.perf_counter() - t0) * 1000),
                              output_refs=[plan.plan_id])
            result["stages"]["repair_plan"] = {
                "plan_id": plan.plan_id,
                "status": plan.status.value,
                "confidence": plan.root_cause_confidence,
                "risk_level": plan.overall_risk_level.value,
                "strategies": len(plan.strategies),
                "requires_approval": plan.requires_approval,
                "uncertainty_flags": plan.uncertainty_flags,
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

        # ── Repair eligibility ────────────────────────────────────────
        strategy = plan.recommended_strategy()
        eligibility_errors: list[str] = []
        if plan.status.value != "planned":
            eligibility_errors.append(f"plan is not eligible for execution: {plan.status.value}")
        if rc_confidence < 0.4:
            eligibility_errors.append(f"root-cause confidence is too low: {rc_confidence:.2f}")
        if strategy is None or strategy.strategy_type.value == "unknown":
            eligibility_errors.append("no concrete repair strategy")
        if strategy is not None and not strategy.affected_files:
            eligibility_errors.append("repair strategy has no affected files")
        if eligibility_errors:
            self.record_stage(
                incident_id, "repair_eligibility", "blocked",
                error_details="; ".join(eligibility_errors),
            )
            self.transition_state(incident_id, IncidentState.POLICY_REVIEW)
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].extend(eligibility_errors)
            return result

        # ── Stage 5: Policy Evaluation ─────────────────────────────
        # SECURITY: Fail CLOSED on all policy errors.  Any exception during
        # policy evaluation blocks patch generation.  Execution NEVER falls
        # through to patch generation without an explicit ALLOW decision.
        self.transition_state(incident_id, IncidentState.POLICY_REVIEW)
        policy_engine = None
        try:
            from policies.repair_policy_engine import RepairPolicyEngine
            policy_engine = RepairPolicyEngine(db_path=self._db_path)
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
            if policy_engine is not None:
                policy_engine.close()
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

        # Inspect decision — only continue on explicit ALLOW
        if decision.decision.value == "reject":
            policy_engine.close()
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
                logger.error("Could not persist approval request: %s", ap_exc)
                result["stages"]["approval"] = {"status": "error", "reason": str(ap_exc)}
                result["errors"].append(f"approval_persistence: {ap_exc}")
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
                return result
            finally:
                policy_engine.close()
            self.transition_state(incident_id, IncidentState.APPROVAL_REQUIRED)
            result["final_state"] = IncidentState.APPROVAL_REQUIRED.value
            return result
        elif decision.decision.value != "allow":
            # Any unrecognised decision type also blocks execution
            policy_engine.close()
            logger.error("Unknown policy decision '%s' — blocking repair (fail closed)", decision.decision.value)
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append(f"Unknown policy decision: {decision.decision.value}")
            return result
        # decision.decision.value == "allow" → fall through to patch generation
        policy_engine.close()

        self.transition_state(incident_id, IncidentState.PATCH_GENERATED)
        return self._execute_approved_repair(
            incident_id, plan, result, test_files, repair_context
        )

    def _execute_approved_repair(
        self,
        incident_id: str,
        plan: Any,
        result: dict[str, Any],
        test_files: list[str],
        repair_context: dict[str, Any],
    ) -> dict[str, Any]:
        """Run baseline, snapshot, apply, verify, and recover under file locks."""
        strategy = plan.recommended_strategy()
        if strategy is None:
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append("No repair strategy available")
            return result
        try:
            target_paths = [
                str(canonical_target(self._project_root, path))
                for path in strategy.affected_files
            ]
            plan_paths = {
                str(canonical_target(self._project_root, path))
                for path in plan.affected_files
            }
        except ValueError as exc:
            self.record_stage(incident_id, "repair_eligibility", "blocked", error_details=str(exc))
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append(str(exc))
            return result
        if not target_paths or not set(target_paths).issubset(plan_paths):
            self.record_stage(
                incident_id, "repair_eligibility", "blocked",
                error_details="Strategy targets are outside the approved plan scope",
            )
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append("Strategy targets are outside the approved plan scope")
            return result
        if not test_files:
            self.record_stage(
                incident_id, "baseline_validation", "blocked",
                error_details="No affected test files were supplied",
            )
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append("No affected test files were supplied")
            return result
        if not self.acquire_locks(target_paths, incident_id):
            self.record_stage(
                incident_id, "resource_lock", "blocked",
                error_details="One or more repair targets are locked",
            )
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            result["errors"].append("Repair targets are locked by another incident")
            return result

        gen = None
        patch = None
        snapshot = None
        try:
            from validation.validation_engine import ValidationEngine
            validator = ValidationEngine(project_root=self._project_root)
            t0 = time.perf_counter()
            baseline_results = validator.run_baseline(test_files)
            baseline_failures = [
                item.test_name for item in baseline_results
                if item.status in ("failed", "error")
            ]
            baseline_errors = [item for item in baseline_results if item.status == "error"]
            result["stages"]["baseline"] = {
                "tests_run": sum(item.status in ("passed", "failed", "error") for item in baseline_results),
                "failures": baseline_failures,
                "reproduced": bool(baseline_failures) and not baseline_errors,
            }
            if not baseline_failures or baseline_errors:
                reason = "Baseline test execution errored" if baseline_errors else "Baseline did not reproduce a failure"
                self.record_stage(
                    incident_id, "baseline_validation", "blocked",
                    int((time.perf_counter() - t0) * 1000),
                    error_details=reason,
                )
                result["errors"].append(reason)
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
                return result
            self.record_stage(
                incident_id, "baseline_validation", "completed",
                int((time.perf_counter() - t0) * 1000),
                metadata={"failures": baseline_failures},
            )

            from repair.patch_generator_engine import PatchGeneratorEngine
            gen = PatchGeneratorEngine(db_path=self._db_path, project_root=self._project_root)
            patch = gen.generate(
                plan,
                error_type=repair_context.get("error_type", ""),
                error_message=repair_context.get("error_message", ""),
                related_function=repair_context.get("related_function", ""),
            )
            self.conn.execute(
                "UPDATE engineering_incidents SET patch_id=? WHERE incident_id=?",
                (patch.patch_id, incident_id),
            )
            self.conn.commit()
            self.record_stage(incident_id, "patch_generation", "completed", output_refs=[patch.patch_id])
            result["stages"]["patch"] = {
                "patch_id": patch.patch_id,
                "status": patch.status.value,
                "file_count": len(patch.file_patches),
                "validation_errors": patch.validation_errors[:5],
            }
            if patch.status.value != "validated":
                self.record_stage(
                    incident_id, "patch_generation", "error",
                    error_details="; ".join(patch.validation_errors) or "Patch was not validated",
                )
                result["errors"].append("Patch validation failed")
                self.transition_state(incident_id, IncidentState.FAILED)
                result["final_state"] = IncidentState.FAILED.value
                result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
                self._try_persist_repair_report(incident_id, result["repair_report"], result)
                return result

            from repair.rollback_engine import RollbackEngine
            rb_engine = RollbackEngine(db_path=self._db_path, project_root=self._project_root)
            try:
                snapshot = rb_engine.create_snapshot(patch, plan)
            finally:
                rb_engine.close()
            self.conn.execute(
                "UPDATE engineering_incidents SET snapshot_id=? WHERE incident_id=?",
                (snapshot.snapshot_id, incident_id),
            )
            self.conn.commit()
            self.record_stage(
                incident_id, "pre_repair_snapshot", "completed",
                output_refs=[snapshot.snapshot_id],
            )
            result["stages"]["snapshot"] = {
                "snapshot_id": snapshot.snapshot_id,
                "files_snapshotted": len(snapshot.file_snapshots),
                "git_state": snapshot.git_state[:8] if snapshot.git_state else "",
            }

            if not self.transition_state(incident_id, IncidentState.READY_TO_APPLY):
                raise RuntimeError("Could not persist ready-to-apply state")
            if not self.transition_state(incident_id, IncidentState.APPLYING):
                raise RuntimeError("Could not persist applying state")
            try:
                applied_files = gen.apply_patch(patch)
            except Exception as exc:
                self.record_stage(incident_id, "patch_application", "error", error_details=str(exc))
                result["errors"].append(f"apply: {exc}")
                result["stages"]["applied"] = {"applied": False, "error": str(exc)}
                recovered = self._rollback_after_failure(
                    incident_id, snapshot, gen, patch, result, f"Apply failed: {exc}"
                )
                self.transition_state(
                    incident_id,
                    IncidentState.ROLLED_BACK if recovered else IncidentState.FAILED,
                )
                result["final_state"] = (
                    IncidentState.ROLLED_BACK.value if recovered else IncidentState.FAILED.value
                )
                result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
                self._try_persist_repair_report(incident_id, result["repair_report"], result)
                return result
            self.record_stage(
                incident_id, "patch_application", "completed",
                metadata={"files_applied": len(applied_files)},
            )
            result["stages"]["applied"] = {"applied": True, "files_applied": applied_files}

            if not self.transition_state(incident_id, IncidentState.VERIFYING):
                raise RuntimeError("Could not persist verifying state")
            validation_report = validator.validate(
                patch=patch,
                plan=plan,
                baseline_failures=baseline_failures,
                affected_test_files=test_files,
                root_cause_description=plan.root_cause_description,
            )
            self.record_stage(
                incident_id, "validation", "completed",
                metadata={
                    "verdict": validation_report.verdict.value,
                    "tests_run": validation_report.tests_run,
                },
            )
            result["stages"]["validation"] = {
                "verdict": validation_report.verdict.value,
                "tests_run": validation_report.tests_run,
                "tests_passed": validation_report.tests_passed,
                "tests_failed": validation_report.tests_failed,
                "regressions": len(validation_report.new_failures),
                "root_cause_addressed": validation_report.root_cause_addressed,
            }
            if validation_report.verdict.value != "passed":
                reason = f"Validation {validation_report.verdict.value}"
                result["errors"].append(reason)
                recovered = self._rollback_after_failure(
                    incident_id, snapshot, gen, patch, result, reason
                )
                self.transition_state(
                    incident_id,
                    IncidentState.ROLLED_BACK if recovered else IncidentState.FAILED,
                )
                result["final_state"] = (
                    IncidentState.ROLLED_BACK.value if recovered else IncidentState.FAILED.value
                )
                result["repair_report"] = self._build_repair_report(
                    incident_id, result, plan, patch, validation_report
                )
                self._try_persist_repair_report(incident_id, result["repair_report"], result)
                return result

            rb_engine = RollbackEngine(db_path=self._db_path, project_root=self._project_root)
            try:
                rb_engine.mark_verified(
                    snapshot,
                    f"Validation passed: {validation_report.tests_passed} tests; "
                    f"{len(validation_report.resolved_failures)} baseline failures resolved",
                )
            finally:
                rb_engine.close()
            self._record_learning_outcome(incident_id, plan, patch, validation_report.verdict.value)
            result["final_state"] = IncidentState.RESOLVED.value
            result["success"] = True
            result["repair_report"] = self._build_repair_report(
                incident_id, result, plan, patch, validation_report
            )
            self._persist_repair_report(incident_id, result["repair_report"])
            if not self.transition_state(incident_id, IncidentState.RESOLVED):
                result["success"] = False
                result["final_state"] = IncidentState.FAILED.value
                result["errors"].append("Could not persist resolved incident state")
                recovered = self._rollback_after_failure(
                    incident_id, snapshot, gen, patch, result,
                    "Resolved incident state could not be persisted",
                )
                self.transition_state(
                    incident_id,
                    IncidentState.ROLLED_BACK if recovered else IncidentState.FAILED,
                )
                result["final_state"] = (
                    IncidentState.ROLLED_BACK.value if recovered else IncidentState.FAILED.value
                )
                result["repair_report"] = self._build_repair_report(
                    incident_id, result, plan, patch, validation_report
                )
                self._try_persist_repair_report(incident_id, result["repair_report"], result)
            return result
        except Exception as exc:
            result["success"] = False
            self.record_stage(incident_id, "repair_execution", "error", error_details=str(exc))
            result["errors"].append(f"repair_execution: {exc}")
            if snapshot is not None:
                self._rollback_after_failure(
                    incident_id, snapshot, gen, patch, result, f"Repair execution error: {exc}"
                )
            current = self.get_incident(incident_id)
            if current and current["state"] in (
                IncidentState.APPLYING.value, IncidentState.VERIFYING.value
            ):
                self.transition_state(
                    incident_id,
                    IncidentState.ROLLED_BACK if result["stages"].get("rollback", {}).get("rolled_back") else IncidentState.FAILED,
                )
            elif current and current["state"] not in (
                IncidentState.ROLLED_BACK.value, IncidentState.FAILED.value
            ):
                self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = (self.get_incident(incident_id) or {}).get("state", IncidentState.FAILED.value)
            result["repair_report"] = self._build_repair_report(incident_id, result, plan, patch)
            self._try_persist_repair_report(incident_id, result["repair_report"], result)
            return result
        finally:
            if gen is not None:
                gen.close()
            self.release_all_locks(incident_id)

    def _rollback_after_failure(
        self,
        incident_id: str,
        snapshot: Any,
        gen: Any,
        patch: Any,
        result: dict[str, Any],
        reason: str,
    ) -> bool:
        from repair.rollback_engine import RollbackEngine
        rb_engine = RollbackEngine(db_path=self._db_path, project_root=self._project_root)
        try:
            rollback_result = rb_engine.rollback(snapshot, reason=reason)
            verified = rollback_result.success and rb_engine.verify_recovery(snapshot)
            restored = rollback_result.restored_files
            failed = rollback_result.failed_files
            error = rollback_result.error
        except Exception as exc:
            verified = False
            restored = []
            failed = []
            error = str(exc)
        finally:
            rb_engine.close()
        if patch is not None:
            patch.status = patch.status.__class__.ROLLED_BACK if verified else patch.status.__class__.REJECTED
            if gen is not None:
                try:
                    gen.persist(patch)
                except Exception as exc:
                    verified = False
                    error = "; ".join(filter(None, [error, f"patch status persistence: {exc}"]))
        result["stages"]["rollback"] = {
            "rolled_back": verified,
            "verified": verified,
            "reason": reason,
            "restored_files": restored,
            "failed_files": failed,
            "error": error,
        }
        self.record_stage(
            incident_id, "rollback", "completed" if verified else "error",
            metadata={"restored_files": len(restored), "success": verified},
            error_details=error,
        )
        return verified

    def _record_learning_outcome(
        self, incident_id: str, plan: Any, patch: Any, verdict: str
    ) -> None:
        try:
            from repair.learning_engine import LearningEngine
            from repair.learning_models import LearningOutcome, RepairOutcomeRecord
            learning = LearningEngine(db_path=self._db_path)
            try:
                learning.record_outcome(RepairOutcomeRecord(
                    plan_id=plan.plan_id,
                    incident_id=incident_id,
                    strategy_type=plan.recommended_strategy().strategy_type.value,
                    error_signature=plan.root_cause_description[:100],
                    affected_files=plan.affected_files,
                    patch_id=patch.patch_id,
                    validation_verdict=verdict,
                    outcome=LearningOutcome.SUCCESS,
                    confidence_before=plan.root_cause_confidence,
                    confidence_after=plan.root_cause_confidence,
                ))
            finally:
                learning.close()
            self.record_stage(incident_id, "memory_update", "completed")
        except Exception as exc:
            self.record_stage(incident_id, "memory_update", "error", error_details=str(exc))

    def resume_approved_incident(self, incident_id: str, approver: str) -> dict[str, Any]:
        """Resume a paused repair only against its persisted approved request."""
        result: dict[str, Any] = {
            "incident_id": incident_id,
            "stages": {},
            "final_state": "",
            "success": False,
            "errors": [],
        }
        incident = self.get_incident(incident_id)
        if not incident or incident["state"] != IncidentState.APPROVAL_REQUIRED.value:
            result["errors"].append("Incident is not awaiting approval")
            result["final_state"] = (incident or {}).get("state", IncidentState.FAILED.value)
            return result
        from policies.repair_policy_engine import RepairPolicyEngine
        from repair.repair_planner import RepairPlanner
        policy = RepairPolicyEngine(db_path=self._db_path)
        planner = RepairPlanner(db_path=self._db_path)
        try:
            approval = policy.get_approval(incident["approval_id"])
            plan = planner.get_plan(incident["plan_id"])
            if not approval or not plan:
                raise ValueError("Approval request or repair plan is missing")
            if approval["status"] != "approved":
                raise ValueError("Approval has not been granted")
            if approval["approver_identity"] != approver.strip():
                raise ValueError("Approval identity does not match")
            if approval["plan_id"] != plan.plan_id or approval["incident_id"] != incident_id:
                raise ValueError("Approval does not belong to this incident and plan")
            approved_paths = {
                str(canonical_target(self._project_root, path))
                for path in json.loads(approval["affected_resources"])
            }
            plan_paths = {
                str(canonical_target(self._project_root, path))
                for path in plan.affected_files
            }
            if approved_paths != plan_paths:
                raise ValueError("Approved repair scope has changed")
            audit = policy.get_audit_trail(plan_id=plan.plan_id)
            if not any(row["decision"] == "require_approval" for row in audit):
                raise ValueError("No persisted approval-required policy decision")
        except Exception as exc:
            result["errors"].append(str(exc))
            self.transition_state(incident_id, IncidentState.FAILED)
            result["final_state"] = IncidentState.FAILED.value
            return result
        finally:
            planner.close()
            policy.close()

        metadata = json.loads(incident["metadata"] or "{}")
        context = metadata.get("repair_context", {})
        result["stages"]["evidence"] = {
            "root_cause": {
                "top_hypothesis": plan.root_cause_description,
                "confidence": plan.root_cause_confidence,
            }
        }
        result["stages"]["repair_plan"] = {
            "plan_id": plan.plan_id,
            "status": plan.status.value,
            "confidence": plan.root_cause_confidence,
            "risk_level": plan.overall_risk_level.value,
            "strategies": len(plan.strategies),
            "requires_approval": plan.requires_approval,
        }
        result["stages"]["approval"] = {
            "status": "approved",
            "approval_id": approval["approval_id"],
            "approver": approval["approver_identity"],
        }
        self.record_stage(incident_id, "approval_resume", "completed", output_refs=[approval["approval_id"]])
        if not self.transition_state(incident_id, IncidentState.PATCH_GENERATED):
            result["errors"].append("Could not resume incident state")
            result["final_state"] = (self.get_incident(incident_id) or {}).get("state", IncidentState.FAILED.value)
            return result
        return self._execute_approved_repair(
            incident_id, plan, result, list(context.get("test_files", [])), context
        )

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
            "rolled_back": result.get("stages", {}).get("rollback", {}).get("rolled_back", False),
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
        row = self.conn.execute(
            "SELECT metadata FROM engineering_incidents WHERE incident_id=?",
            (incident_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Incident not found: {incident_id}")
        existing = json.loads(row["metadata"] or "{}")
        existing["repair_report"] = report
        cursor = self.conn.execute(
            "UPDATE engineering_incidents SET metadata=?, updated_at=? WHERE incident_id=?",
            (json.dumps(existing, default=str), datetime.now(UTC).isoformat(), incident_id),
        )
        if cursor.rowcount != 1:
            raise RuntimeError(f"Repair report persistence failed: {incident_id}")
        self.conn.commit()

    def _try_persist_repair_report(
        self, incident_id: str, report: dict[str, Any], result: dict[str, Any]
    ) -> None:
        try:
            self._persist_repair_report(incident_id, report)
        except Exception as exc:
            message = f"repair_report_persistence: {exc}"
            logger.error("Failed to persist repair report for %s: %s", incident_id, exc)
            result["errors"].append(message)
            try:
                current = self.get_incident(incident_id)
                if current:
                    metadata = json.loads(current["metadata"] or "{}")
                    metadata["repair_report_persistence_error"] = message
                    self.conn.execute(
                        "UPDATE engineering_incidents SET metadata=? WHERE incident_id=?",
                        (json.dumps(metadata, default=str), incident_id),
                    )
                    self.conn.commit()
            except Exception as metadata_exc:
                logger.critical(
                    "Could not persist repair report error for %s: %s",
                    incident_id, metadata_exc,
                )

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
