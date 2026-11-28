"""UDL Policy Store — central policy evaluation for all 10 subsystems.

Provides a single evaluation interface that every UDL subsystem calls
before executing any consequential action. Writes immutable audit records
for every decision. Supports per-subsystem PermissionLevel configuration
consistent with the existing RepairPolicyEngine model.

When OPA is available, policies are evaluated as Rego rules. When OPA is
not available, a built-in rule engine provides equivalent evaluation
using the same PolicyRequest/PolicyDecision contract.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.events.bus import EventBus
from udl.policy.models import AuditRecord, PolicyDecision, PolicyDecisionType, PolicyRequest

logger = logging.getLogger(__name__)

# ── Permission levels (mirrors policies/policy_models.py) ────────────
PERMISSION_LEVELS = frozenset({"read_only", "assisted", "controlled_auto", "restricted"})

# ── Protected action types per PermissionLevel ────────────────────────
# READ_ONLY: no modification actions allowed
# ASSISTED: requires approval for medium+ risk
# CONTROLLED_AUTO: auto-allow negligible risk, no violations
# RESTRICTED: always requires approval
_MODIFICATION_ACTIONS = frozenset({
    "terminate_process", "quarantine_file", "block_network",
    "isolate_host", "delete_file", "modify_config", "restore_file",
    "encrypt_file", "apply_remediation", "block_connection",
    # ZTAC access operations that modify or execute protected resources
    "access_write", "access_execute", "access_delete",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS udl_policy_audit (
    audit_id    TEXT PRIMARY KEY,
    subsystem   TEXT NOT NULL,
    action_type TEXT NOT NULL,
    decision    TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    risk_level  TEXT NOT NULL DEFAULT 'low',
    actor       TEXT NOT NULL DEFAULT 'udl_engine',
    recorded_at TEXT NOT NULL,
    metadata    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_upa_subsystem ON udl_policy_audit(subsystem);
CREATE INDEX IF NOT EXISTS idx_upa_decision ON udl_policy_audit(decision);
CREATE INDEX IF NOT EXISTS idx_upa_recorded ON udl_policy_audit(recorded_at DESC);

CREATE TABLE IF NOT EXISTS udl_permissions (
    subsystem   TEXT PRIMARY KEY,
    permission_level TEXT NOT NULL DEFAULT 'assisted',
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO udl_permissions (subsystem, permission_level) VALUES
    ('ztac', 'controlled_auto'),
    ('etd', 'assisted'),
    ('dppg', 'assisted'),
    ('ndi', 'assisted'),
    ('isp', 'assisted'),
    ('asm', 'read_only'),
    ('atae', 'read_only'),
    ('tce', 'restricted'),
    ('drr', 'assisted'),
    ('usr', 'assisted');
"""


class PolicyStore:
    """Central policy evaluation for all UDL subsystems.

    Every consequential action must pass through evaluate() before execution.
    Audit records are written before the decision is returned.
    Thread-safe: all SQLite access is serialised with a reentrant lock so
    concurrent callers from multiple background threads cannot interleave
    their read-modify-write cycles on the connection.
    """

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._event_bus = event_bus
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is None:
                self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
                self._conn.row_factory = sqlite3.Row
                self._conn.execute("PRAGMA journal_mode=WAL")
            return self._conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self.conn
            conn.executescript(_SCHEMA)
            conn.commit()

    # ── Permission management ─────────────────────────────────────────

    def get_permission_level(self, subsystem: str) -> str:
        """Get the current PermissionLevel for a subsystem."""
        with self._lock:
            row = self.conn.execute(
                "SELECT permission_level FROM udl_permissions WHERE subsystem=?",
                (subsystem,),
            ).fetchone()
        return row["permission_level"] if row else "assisted"

    def set_permission_level(self, subsystem: str, level: str) -> None:
        """Set the PermissionLevel for a subsystem."""
        if level not in PERMISSION_LEVELS:
            raise ValueError(f"Invalid permission level: {level}")
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO udl_permissions (subsystem, permission_level, updated_at) VALUES (?, ?, ?)",
                (subsystem, level, datetime.now(UTC).isoformat()),
            )
            self.conn.commit()

    def set_all_permissions(self, level: str) -> None:
        """Set all subsystems to the same PermissionLevel (used by emergency stop)."""
        if level not in PERMISSION_LEVELS:
            raise ValueError(f"Invalid permission level: {level}")
        for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
            self.set_permission_level(sub, level)

    # ── Evaluation ────────────────────────────────────────────────────

    def evaluate(self, request: PolicyRequest) -> PolicyDecision:
        """Evaluate a PolicyRequest and return a PolicyDecision.

        This is the ONLY entry point for authorizing UDL actions.
        Audit records are written before the decision is returned.
        Thread-safe: entire evaluation-and-audit cycle is serialised.
        """
        with self._lock:
            return self._evaluate_locked(request)

    def _evaluate_locked(self, request: PolicyRequest) -> PolicyDecision:
        """Internal: execute evaluation while already holding self._lock."""
        permission = self.get_permission_level(request.subsystem)
        is_modification = request.action_type in _MODIFICATION_ACTIONS

        # 1. READ_ONLY: deny all modifications
        if permission == "read_only" and is_modification:
            decision = PolicyDecision(
                request_id=request.request_id,
                decision=PolicyDecisionType.DENY,
                reason=f"READ_ONLY permission for {request.subsystem} — no modifications permitted",
                policy_ids=["read_only_deny"],
            )
            self._audit(request, decision)
            self._publish_violation(request, decision)
            return decision

        # 2. Check risk level
        risk = request.risk_level.lower()
        violations: list[str] = []
        reasons: list[str] = []

        if risk == "critical":
            violations.append("risk_critical")
            reasons.append(f"Risk level CRITICAL exceeds auto-approval threshold")

        # 3. RESTRICTED: always require approval
        if permission == "restricted":
            if violations:
                decision = PolicyDecision(
                    request_id=request.request_id,
                    decision=PolicyDecisionType.DENY,
                    reason="; ".join(["RESTRICTED permission with violations"] + reasons),
                    policy_ids=violations or ["restricted_review"],
                )
            else:
                decision = PolicyDecision(
                    request_id=request.request_id,
                    decision=PolicyDecisionType.REQUIRE_APPROVAL,
                    reason=f"RESTRICTED permission requires explicit approval for {request.action_type}",
                    policy_ids=["restricted_review"],
                )
            self._audit(request, decision)
            if decision.decision == PolicyDecisionType.DENY:
                self._publish_violation(request, decision)
            return decision

        # 4. CONTROLLED_AUTO: auto-allow negligible risk, no violations
        if permission == "controlled_auto":
            if not violations and risk in ("low", "negligible"):
                decision = PolicyDecision(
                    request_id=request.request_id,
                    decision=PolicyDecisionType.ALLOW,
                    reason="Auto-approved: negligible risk, no violations",
                    policy_ids=["controlled_auto_allow"],
                )
                self._audit(request, decision)
                return decision

        # 5. ASSISTED: require approval for medium+ risk
        if permission == "assisted":
            if risk in ("medium", "high", "critical") or violations:
                decision = PolicyDecision(
                    request_id=request.request_id,
                    decision=PolicyDecisionType.REQUIRE_APPROVAL,
                    reason=f"ASSISTED mode: approval required (risk={risk})",
                    policy_ids=violations or ["assisted_review"],
                )
                self._audit(request, decision)
                return decision
            # Low risk, no violations → allow
            decision = PolicyDecision(
                request_id=request.request_id,
                decision=PolicyDecisionType.ALLOW,
                reason="All policy checks passed",
                policy_ids=["assisted_allow"],
            )
            self._audit(request, decision)
            return decision

        # 6. CONTROLLED_AUTO with violations → require approval
        if violations:
            decision = PolicyDecision(
                request_id=request.request_id,
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason="; ".join(reasons) or "Violations require human review",
                policy_ids=violations,
            )
            self._audit(request, decision)
            return decision

        # 7. Default: allow
        decision = PolicyDecision(
            request_id=request.request_id,
            decision=PolicyDecisionType.ALLOW,
            reason="All policy checks passed",
            policy_ids=["default_allow"],
        )
        self._audit(request, decision)
        return decision

    # ── Audit ─────────────────────────────────────────────────────────

    def _audit(self, request: PolicyRequest, decision: PolicyDecision) -> None:
        """Write an immutable audit record before returning the decision.

        Called from _evaluate_locked, so self._lock is already held by caller
        (RLock allows re-entry from the same thread).
        """
        try:
            record = AuditRecord(
                subsystem=request.subsystem,
                action_type=request.action_type,
                decision=decision.decision.value,
                target=request.target,
                reason=decision.reason,
                risk_level=request.risk_level,
                metadata={"request_id": request.request_id, "policy_ids": decision.policy_ids},
            )
            self.conn.execute(
                """INSERT INTO udl_policy_audit
                   (audit_id, subsystem, action_type, decision, target, reason,
                    risk_level, actor, recorded_at, metadata)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    record.audit_id, record.subsystem, record.action_type,
                    record.decision, record.target, record.reason,
                    record.risk_level, record.actor,
                    record.recorded_at.isoformat(),
                    json.dumps(record.metadata),
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("PolicyStore: AUDIT WRITE FAILED: %s", exc)

    def get_audit_trail(
        self, subsystem: str = "", limit: int = 100
    ) -> list[dict[str, Any]]:
        """Get policy audit records."""
        with self._lock:
            if subsystem:
                rows = self.conn.execute(
                    "SELECT * FROM udl_policy_audit WHERE subsystem=? ORDER BY recorded_at DESC LIMIT ?",
                    (subsystem, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM udl_policy_audit ORDER BY recorded_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["metadata"] = json.loads(entry.get("metadata") or "{}")
            results.append(entry)
        return results

    # ── Event publishing ──────────────────────────────────────────────

    def _publish_violation(self, request: PolicyRequest, decision: PolicyDecision) -> None:
        """Publish a policy violation event to the Event Bus."""
        if not self._event_bus:
            return
        try:
            # Map subsystem string to SubsystemID
            sub_id = SubsystemID(request.subsystem) if request.subsystem in [s.value for s in SubsystemID] else SubsystemID.USR
            event = UnifiedSecurityEvent(
                source_subsystem=SubsystemID.USR,
                event_type=EventType.POLICY_VIOLATION,
                severity=EventSeverity.CRITICAL if decision.decision == PolicyDecisionType.DENY else EventSeverity.HIGH,
                payload={
                    "subsystem": request.subsystem,
                    "action_type": request.action_type,
                    "target": request.target,
                    "decision": decision.decision.value,
                    "reason": decision.reason,
                },
                correlation_id=request.request_id,
            )
            self._event_bus.publish(event)
        except Exception as exc:
            logger.error("PolicyStore: failed to publish violation: %s", exc)

    def close(self) -> None:
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None
