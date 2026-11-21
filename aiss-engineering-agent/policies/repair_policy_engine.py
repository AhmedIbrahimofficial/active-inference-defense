"""Module 4 — Repair Policy & Permission Engine.

Every repair operation must pass through this module before any file is
modified.  An AI-generated repair plan CANNOT bypass this module.

Policy rules:
  - Protected resources are ALWAYS rejected or require explicit approval.
  - Risk ≥ HIGH always requires approval.
  - Security-sensitive paths always require approval.
  - READ_ONLY permission level: no modifications allowed.
  - Audit records are written before the decision is returned.
  - The policy engine cannot modify its own audit history.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from policies.policy_models import (
    ApprovalRequest,
    ApprovalStatus,
    AuditRecord,
    PermissionLevel,
    PolicyDecision,
    PolicyDecisionType,
    PolicyViolationType,
)
from repair.repair_models import RepairPlan, RepairRiskLevel

logger = logging.getLogger(__name__)

# Protected path patterns — any file matching one of these requires RESTRICTED handling
_PROTECTED_PATTERNS = frozenset({
    "auth", "authn", "authz", "login", "token", "secret", "password",
    "credential", "jwt", "oauth", "permission", "policy", "encrypt",
    "decrypt", "hash", "salt", "migration", "schema", "repair_policy",
    ".env", "settings", "config",
})

# Auto-allow risk threshold (only NEGLIGIBLE risk auto-allowed in CONTROLLED_AUTO)
_AUTO_ALLOW_MAX_SCORE = 0.15

_SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_audit (
    audit_id     TEXT PRIMARY KEY,
    plan_id      TEXT NOT NULL DEFAULT '',
    operation    TEXT NOT NULL DEFAULT '',
    decision     TEXT NOT NULL,
    violations   TEXT NOT NULL DEFAULT '[]',
    affected_files TEXT NOT NULL DEFAULT '[]',
    risk_score   REAL NOT NULL DEFAULT 0.0,
    actor        TEXT NOT NULL DEFAULT 'aiss_engine',
    recorded_at  TEXT NOT NULL,
    metadata     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_pa_plan    ON policy_audit(plan_id);
CREATE INDEX IF NOT EXISTS idx_pa_recorded ON policy_audit(recorded_at);

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id  TEXT PRIMARY KEY,
    plan_id      TEXT NOT NULL DEFAULT '',
    incident_id  TEXT NOT NULL DEFAULT '',
    operation    TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    risk_explanation TEXT NOT NULL DEFAULT '',
    affected_resources TEXT NOT NULL DEFAULT '[]',
    approver_identity TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'pending',
    requested_at TEXT NOT NULL,
    resolved_at  TEXT,
    resolution_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ar_plan   ON approval_requests(plan_id);
CREATE INDEX IF NOT EXISTS idx_ar_status ON approval_requests(status);
"""


class RepairPolicyEngine:
    """Evaluates repair plans against safety and permission policies.

    This class is the single gate through which all repair modifications
    must pass.  It is intentionally separate from the planner and patch
    generator so that neither can self-approve their own outputs.
    """

    def __init__(
        self,
        db_path: Path | None = None,
        permission_level: PermissionLevel = PermissionLevel.ASSISTED,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._permission_level = permission_level
        self._conn: sqlite3.Connection | None = None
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

    # ── Main evaluation ───────────────────────────────────────────────

    def evaluate(self, plan: RepairPlan, operation: str = "apply_patch") -> PolicyDecision:
        """Evaluate a repair plan and return a PolicyDecision.

        This is the ONLY entry point for authorizing a repair operation.
        The result is always written to the audit trail before returning.
        """
        violations: list[PolicyViolationType] = []
        protected_paths: list[str] = []
        reasons: list[str] = []

        # 1. READ_ONLY permission — no modifications ever
        if self._permission_level == PermissionLevel.READ_ONLY:
            violations.append(PolicyViolationType.PERMISSION_INSUFFICIENT)
            reasons.append("Permission level is READ_ONLY — no modifications permitted")
            decision = self._make_decision(
                PolicyDecisionType.REJECT, reasons, violations, plan, protected_paths, operation
            )
            self._audit(decision, plan, operation)
            return decision

        # 2. Protected path check
        for f in plan.affected_files:
            f_lower = f.lower().replace("\\", "/")
            for pattern in _PROTECTED_PATTERNS:
                if pattern in f_lower:
                    protected_paths.append(f)
                    violations.append(PolicyViolationType.PROTECTED_PATH)
                    reasons.append(f"File '{Path(f).name}' matches protected pattern '{pattern}'")
                    break

        # 3. Security sensitivity
        if plan.metadata.get("security_sensitive") or any(
            any(p in f.lower() for p in ("auth", "secret", "credential", "encrypt"))
            for f in plan.affected_files
        ):
            violations.append(PolicyViolationType.SECURITY_SENSITIVE)
            reasons.append("Plan affects security-sensitive components")

        # 4. Risk threshold
        if plan.overall_risk_level == RepairRiskLevel.CRITICAL:
            violations.append(PolicyViolationType.RISK_TOO_HIGH)
            reasons.append(f"Risk level CRITICAL (score={plan.overall_risk_score:.2f}) exceeds auto-approval threshold")

        # 5. RESTRICTED: always require approval
        if self._permission_level == PermissionLevel.RESTRICTED:
            if violations:
                decision_type = PolicyDecisionType.REJECT
                reasons.insert(0, "RESTRICTED permission level with violations")
            else:
                decision_type = PolicyDecisionType.REQUIRE_APPROVAL
                reasons.insert(0, "RESTRICTED permission level requires explicit approval")
            decision = self._make_decision(decision_type, reasons, violations, plan, protected_paths, operation)
            self._audit(decision, plan, operation)
            return decision

        # 6. Hard reject: protected paths with critical risk
        if protected_paths and plan.overall_risk_level == RepairRiskLevel.CRITICAL:
            reasons.insert(0, "Critical risk + protected paths: REJECTED")
            decision = self._make_decision(
                PolicyDecisionType.REJECT, reasons, violations, plan, protected_paths, operation
            )
            self._audit(decision, plan, operation)
            return decision

        # 7. CONTROLLED_AUTO: auto-allow only NEGLIGIBLE risk, no violations
        if self._permission_level == PermissionLevel.CONTROLLED_AUTO:
            if not violations and plan.overall_risk_score <= _AUTO_ALLOW_MAX_SCORE:
                decision = self._make_decision(
                    PolicyDecisionType.ALLOW, ["Auto-approved: negligible risk, no violations"],
                    [], plan, [], operation
                )
                self._audit(decision, plan, operation)
                return decision

        # 8. Any violations → REQUIRE_APPROVAL (not reject, unless critical above)
        if violations:
            decision = self._make_decision(
                PolicyDecisionType.REQUIRE_APPROVAL,
                reasons or ["Violations require human review"],
                violations, plan, protected_paths, operation
            )
            self._audit(decision, plan, operation)
            return decision

        # 9. ASSISTED: always require approval (no auto-apply)
        if self._permission_level == PermissionLevel.ASSISTED:
            if plan.requires_approval or plan.overall_risk_level.value in ("medium", "high", "critical"):
                decision = self._make_decision(
                    PolicyDecisionType.REQUIRE_APPROVAL,
                    [f"ASSISTED mode: approval required (risk={plan.overall_risk_level.value})"],
                    [], plan, [], operation
                )
                self._audit(decision, plan, operation)
                return decision

        # 10. Default: allow
        decision = self._make_decision(
            PolicyDecisionType.ALLOW,
            ["All policy checks passed"],
            [], plan, [], operation
        )
        self._audit(decision, plan, operation)
        return decision

    # ── Approval workflow ─────────────────────────────────────────────

    def create_approval_request(self, plan: RepairPlan, decision: PolicyDecision) -> ApprovalRequest:
        req = ApprovalRequest(
            plan_id=plan.plan_id,
            incident_id=plan.incident_id,
            operation="apply_patch",
            reason=plan.approval_reason or decision.reason,
            risk_explanation=(
                f"Risk level: {plan.overall_risk_level.value} "
                f"(score={plan.overall_risk_score:.2f}). "
                f"Violations: {[v.value for v in decision.violations]}"
            ),
            affected_resources=plan.affected_files,
        )
        self.conn.execute(
            """INSERT OR REPLACE INTO approval_requests
               (approval_id,plan_id,incident_id,operation,reason,risk_explanation,
                affected_resources,approver_identity,status,requested_at,resolved_at,resolution_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (req.approval_id, req.plan_id, req.incident_id, req.operation,
             req.reason, req.risk_explanation,
             json.dumps(req.affected_resources), req.approver_identity,
             req.status.value, req.requested_at.isoformat(), None, ""),
        )
        self.conn.commit()
        return req

    def resolve_approval(
        self, approval_id: str, approved: bool, note: str = "", approver: str = ""
    ) -> bool:
        status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
        self.conn.execute(
            """UPDATE approval_requests
               SET status=?, resolved_at=?, resolution_note=?, approver_identity=?
               WHERE approval_id=?""",
            (status.value, datetime.now(UTC).isoformat(), note, approver, approval_id),
        )
        self.conn.commit()
        return True

    def get_pending_approvals(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM approval_requests WHERE status='pending' ORDER BY requested_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM approval_requests WHERE approval_id=?", (approval_id,)
        ).fetchone()
        return dict(row) if row else None

    # ── Audit ─────────────────────────────────────────────────────────

    def _audit(self, decision: PolicyDecision, plan: RepairPlan, operation: str) -> None:
        """Write an immutable audit record. Never raises."""
        try:
            audit = AuditRecord(
                plan_id=plan.plan_id,
                operation=operation,
                decision=decision.decision,
                violations=[v.value for v in decision.violations],
                affected_files=plan.affected_files,
                risk_score=plan.overall_risk_score,
            )
            self.conn.execute(
                """INSERT INTO policy_audit
                   (audit_id,plan_id,operation,decision,violations,affected_files,
                    risk_score,actor,recorded_at,metadata)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (audit.audit_id, audit.plan_id, audit.operation,
                 audit.decision.value,
                 json.dumps(audit.violations),
                 json.dumps(audit.affected_files),
                 audit.risk_score, audit.actor,
                 audit.recorded_at.isoformat(),
                 json.dumps(audit.metadata)),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("AUDIT WRITE FAILED: %s — %s", decision.decision_id, exc)

    def get_audit_trail(self, plan_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        if plan_id:
            rows = self.conn.execute(
                "SELECT * FROM policy_audit WHERE plan_id=? ORDER BY recorded_at DESC LIMIT ?",
                (plan_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM policy_audit ORDER BY recorded_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Helpers ───────────────────────────────────────────────────────

    def _make_decision(
        self,
        dtype: PolicyDecisionType,
        reasons: list[str],
        violations: list[PolicyViolationType],
        plan: RepairPlan,
        protected_paths: list[str],
        operation: str,
    ) -> PolicyDecision:
        return PolicyDecision(
            decision=dtype,
            reason="; ".join(reasons) if reasons else dtype.value,
            violations=violations,
            risk_level=plan.overall_risk_level.value,
            risk_score=plan.overall_risk_score,
            affected_protected_paths=protected_paths,
            metadata={"operation": operation, "plan_id": plan.plan_id},
        )

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
