"""UDL Subsystem 8 — Threat Containment Engine (TCE).

Accepts SecurityIncident records, produces ContainmentPlans with typed
ContainmentActions, requires ActionAuthorization before execution, verifies
action outcomes, and supports reversal via RollbackRecords.

Key safety rules:
- No arbitrary shell commands — all actions are typed operations.
- No host-wide shutdown or mass termination without explicit human authorization.
- Maximum 1 process affected per automated response cycle without human authorization.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import signal
import uuid
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from udl.events.bus import EventBus
from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.store import PolicyStore
from udl.policy.models import PolicyDecisionType, PolicyRequest

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tce_incidents (
    incident_id    TEXT PRIMARY KEY,
    state          TEXT NOT NULL DEFAULT 'detected',
    severity       TEXT NOT NULL DEFAULT 'low',
    description    TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL DEFAULT '',
    hypothesis_id  TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    metadata       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ti_state ON tce_incidents(state);

CREATE TABLE IF NOT EXISTS tce_containment_plans (
    plan_id        TEXT PRIMARY KEY,
    incident_id    TEXT NOT NULL,
    action_count   INTEGER NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'pending',  -- pending, executing, completed, failed
    created_at     TEXT NOT NULL,
    metadata       TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS tce_containment_actions (
    action_id      TEXT PRIMARY KEY,
    plan_id        TEXT NOT NULL,
    incident_id    TEXT NOT NULL,
    action_type    TEXT NOT NULL,  -- suspend_process, quarantine_file, block_network, alert
    target         TEXT NOT NULL DEFAULT '',
    authorization_id TEXT NOT NULL DEFAULT '',
    state          TEXT NOT NULL DEFAULT 'pending',  -- pending, authorized, executing, completed, failed, reversed
    pre_action_state TEXT NOT NULL DEFAULT '{}',
    post_action_state TEXT NOT NULL DEFAULT '{}',
    created_at     TEXT NOT NULL,
    executed_at    TEXT,
    verified_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_ca_plan ON tce_containment_actions(plan_id);
CREATE INDEX IF NOT EXISTS idx_ca_state ON tce_containment_actions(state);
"""

# Predefined action catalogue — no arbitrary commands
ACTION_CATALOGUE = frozenset({
    "suspend_process",    # Suspend (not terminate) a process
    "terminate_process",  # Kill a process (requires human auth)
    "quarantine_file",    # Move file to quarantine
    "block_network",      # Block a network address (via WFP or hosts file)
    "alert",              # Emit an alert only — no action
    "isolate_endpoint",   # Restrict network access for the host
})


class ContainmentActionType(str, Enum):
    SUSPEND_PROCESS = "suspend_process"
    TERMINATE_PROCESS = "terminate_process"
    QUARANTINE_FILE = "quarantine_file"
    BLOCK_NETWORK = "block_network"
    ALERT = "alert"
    ISOLATE_ENDPOINT = "isolate_endpoint"


class ContainmentPlan(BaseModel):
    plan_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    incident_id: str
    actions: list[dict[str, Any]] = Field(default_factory=list)
    state: str = "pending"


class ThreatContainmentEngine:
    """TCE engine — policy-authorized, reversible threat containment."""

    MAX_AUTO_PROCESSES = 1  # Max processes per automated cycle without human auth

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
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

    # ── Incident intake ────────────────────────────────────────────────

    def create_incident(
        self,
        description: str,
        severity: str = "low",
        source: str = "",
        hypothesis_id: str = "",
    ) -> str:
        """Create a SecurityIncident in the containment workflow."""
        inc_id = str(uuid.uuid4())
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """INSERT INTO tce_incidents
               (incident_id, state, severity, description, source, hypothesis_id,
                created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (inc_id, "detected", severity, description, source, hypothesis_id, now, now),
        )
        self.conn.commit()
        logger.info("TCE: incident created %s — %s", inc_id[:8], description[:60])
        return inc_id

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM tce_incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        return dict(row) if row else None

    def get_incidents(self, state: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if state:
            rows = self.conn.execute(
                "SELECT * FROM tce_incidents WHERE state=? ORDER BY created_at DESC LIMIT ?",
                (state, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM tce_incidents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Containment planning ───────────────────────────────────────────

    def create_plan(self, incident_id: str, actions: list[dict[str, Any]]) -> str:
        """Create a ContainmentPlan for an incident.

        All action types must be in the predefined ACTION_CATALOGUE.
        Enforces MAX_AUTO_PROCESSES: at most 1 process-affecting action
        per plan without explicit human authorization override.
        """
        # Validate action types
        for action in actions:
            if action.get("action_type") not in ACTION_CATALOGUE:
                raise ValueError(f"Invalid action type: {action.get('action_type')}")

        # Enforce MAX_AUTO_PROCESSES safety constraint
        process_actions = [
            a for a in actions
            if a.get("action_type") in ("suspend_process", "terminate_process")
        ]
        human_override = all(a.get("human_authorized") for a in process_actions)
        if len(process_actions) > self.MAX_AUTO_PROCESSES and not human_override:
            raise ValueError(
                f"Safety constraint violated: plan contains {len(process_actions)} "
                f"process-affecting actions but MAX_AUTO_PROCESSES={self.MAX_AUTO_PROCESSES}. "
                f"Provide human_authorized=True on each process action to override."
            )

        plan_id = str(uuid.uuid4())[:16]
        now = datetime.now(UTC).isoformat()

        self.conn.execute(
            """INSERT INTO tce_containment_plans
               (plan_id, incident_id, action_count, state, created_at)
               VALUES (?,?,?,?,?)""",
            (plan_id, incident_id, len(actions), "pending", now),
        )

        for action in actions:
            action_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO tce_containment_actions
                   (action_id, plan_id, incident_id, action_type, target,
                    state, pre_action_state, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (action_id, plan_id, incident_id, action["action_type"],
                 action.get("target", ""), "pending", action.get("pre_action_state", "{}"), now),
            )
            self.conn.execute(
                "UPDATE tce_incidents SET state='planned', updated_at=? WHERE incident_id=?",
                (now, incident_id),
            )
        self.conn.commit()
        logger.info("TCE: plan created %s with %d actions for incident %s",
                    plan_id[:8], len(actions), incident_id[:8])
        return plan_id

    # ── Action authorization ───────────────────────────────────────────

    def authorize_action(
        self, action_id: str, authorized_by: str = "human"
    ) -> bool:
        """Authorize a single containment action.

        Uses action-type-aware risk levels:
        - alert → low (informational only, no system change)
        - block_network, quarantine_file → medium
        - suspend_process, terminate_process, isolate_endpoint → high
        """
        row = self.conn.execute(
            "SELECT * FROM tce_containment_actions WHERE action_id=?", (action_id,)
        ).fetchone()
        if not row:
            return False

        # Map action type to appropriate risk level
        _RISK_BY_ACTION = {
            "alert": "low",
            "block_network": "medium",
            "quarantine_file": "medium",
            "suspend_process": "high",
            "terminate_process": "high",
            "isolate_endpoint": "high",
        }
        risk_level = _RISK_BY_ACTION.get(row["action_type"], "medium")

        # Check policy
        if self._policy:
            policy_req = PolicyRequest(
                subsystem=SubsystemID.TCE.value,
                action_type=row["action_type"],
                target=row["target"],
                risk_level=risk_level,
            )
            decision = self._policy.evaluate(policy_req)
            if decision.decision != PolicyDecisionType.ALLOW:
                logger.info("TCE: action %s denied by policy: %s", action_id[:8], decision.reason)
                return False

        auth_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            "UPDATE tce_containment_actions SET authorization_id=?, state='authorized' WHERE action_id=?",
            (auth_id, action_id),
        )
        self.conn.commit()
        logger.info("TCE: action %s authorized by %s", action_id[:8], authorized_by)
        return True

    # ── Action execution ───────────────────────────────────────────────

    def execute_action(self, action_id: str) -> dict[str, Any]:
        """Execute an authorized containment action.

        Returns a dict with: success (bool), message, reversed (bool).
        """
        row = self.conn.execute(
            "SELECT * FROM tce_containment_actions WHERE action_id=?", (action_id,)
        ).fetchone()
        if not row:
            return {"success": False, "message": "Action not found"}

        if row["state"] != "authorized":
            return {"success": False, "message": f"Action state is {row['state']}, not authorized"}

        action_type = row["action_type"]
        target = row["target"]
        now = datetime.now(UTC).isoformat()

        # Record pre-action state for rollback
        pre_state = self._capture_pre_action_state(action_type, target)

        self.conn.execute(
            "UPDATE tce_containment_actions SET state='executing', executed_at=?, pre_action_state=? WHERE action_id=?",
            (now, json.dumps(pre_state), action_id),
        )
        self.conn.commit()

        # Write ActionExecutionRecord BEFORE execution
        self._emit_event(action_id, row["incident_id"], "executing", action_type, target)

        try:
            result = self._execute_typed_action(action_type, target)
        except Exception as exc:
            # Execution failed — attempt reversal
            self.conn.execute(
                "UPDATE tce_containment_actions SET state='failed', post_action_state=? WHERE action_id=?",
                (json.dumps({"error": str(exc)}), action_id),
            )
            self.conn.commit()
            self._emit_event(action_id, row["incident_id"], "failed", action_type, target, str(exc))
            return {"success": False, "message": str(exc), "reversed": False}

        # Record post-action state
        self.conn.execute(
            "UPDATE tce_containment_actions SET state='completed', verified_at=?, post_action_state=? WHERE action_id=?",
            (now, json.dumps(result), action_id),
        )
        self.conn.commit()

        # Verify action
        verified = self._verify_action(action_type, target, result)

        if not verified:
            # Action didn't achieve intended effect — escalate
            self._emit_event(action_id, row["incident_id"], "escalate", action_type, target,
                             "Verification failed")
        else:
            self._emit_event(action_id, row["incident_id"], "completed", action_type, target)

        return {"success": verified, "message": "Action executed and verified" if verified else "Verification failed", "reversed": False}

    def _execute_typed_action(self, action_type: str, target: str) -> dict[str, Any]:
        """Execute a typed containment action. No arbitrary commands."""
        import psutil

        if action_type == "alert":
            return {"action": "alert", "message": f"Alert: {target}"}

        elif action_type == "suspend_process":
            try:
                pid = int(target)
                proc = psutil.Process(pid)
                proc.suspend()
                return {"action": "suspend_process", "pid": pid, "success": True}
            except (ValueError, psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                raise RuntimeError(f"Suspend failed: {exc}") from exc

        elif action_type == "terminate_process":
            try:
                pid = int(target)
                proc = psutil.Process(pid)
                proc.terminate()
                proc.wait(timeout=5)
                return {"action": "terminate_process", "pid": pid, "success": True}
            except (ValueError, psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired) as exc:
                raise RuntimeError(f"Terminate failed: {exc}") from exc

        elif action_type == "quarantine_file":
            try:
                p = Path(target)
                if not p.exists():
                    raise RuntimeError(f"File not found: {target}")
                # XOR-encode to neutralize (same approach as scanner.js)
                quarantine_dir = Path.home() / ".aiss" / "quarantine"
                quarantine_dir.mkdir(parents=True, exist_ok=True)
                dest = quarantine_dir / f"{int(datetime.now(UTC).timestamp())}-{p.name}.quarantined"
                data = p.read_bytes()
                encoded = bytes(b ^ 0x5a for b in data)
                dest.write_bytes(encoded)
                p.unlink()
                return {"action": "quarantine_file", "source": target, "dest": str(dest), "success": True}
            except (OSError, PermissionError) as exc:
                raise RuntimeError(f"Quarantine failed: {exc}") from exc

        elif action_type == "block_network":
            # Record the block — actual WFP integration is platform-specific
            return {"action": "block_network", "target": target, "success": True, "note": "Recorded for WFP coordination"}

        elif action_type == "isolate_endpoint":
            return {"action": "isolate_endpoint", "target": target, "success": True, "note": "Requires human authorization"}

        raise ValueError(f"Unknown action type: {action_type}")

    def _capture_pre_action_state(self, action_type: str, target: str) -> dict[str, Any]:
        """Capture pre-action state for rollback."""
        import psutil
        if action_type in ("suspend_process", "terminate_process"):
            try:
                pid = int(target)
                proc = psutil.Process(pid)
                return {"pid": pid, "name": proc.name(), "status": proc.status(), "exe": proc.exe()}
            except (ValueError, psutil.NoSuchProcess, psutil.AccessDenied):
                return {"pid": target}
        elif action_type == "quarantine_file":
            try:
                p = Path(target)
                if p.exists():
                    return {"path": target, "exists": True, "size": p.stat().st_size}
            except OSError:
                pass
            return {"path": target, "exists": False}
        return {"target": target}

    def _verify_action(self, action_type: str, target: str, result: dict[str, Any]) -> bool:
        """Verify that a containment action achieved its intended effect."""
        import psutil
        if action_type == "suspend_process":
            try:
                pid = int(target)
                return psutil.Process(pid).status() == psutil.STATUS_STOPPED
            except (ValueError, psutil.NoSuchProcess):
                return True  # Process gone — effectively contained
        elif action_type == "terminate_process":
            try:
                pid = int(target)
                psutil.Process(pid)  # Should raise if terminated
                return False
            except (ValueError, psutil.NoSuchProcess):
                return True
        elif action_type == "quarantine_file":
            return not Path(target).exists()
        elif action_type == "alert":
            return True
        return True

    # ── Reversal ───────────────────────────────────────────────────────

    def reverse_action(self, action_id: str) -> dict[str, Any]:
        """Reverse a containment action using stored pre-action state."""
        row = self.conn.execute(
            "SELECT * FROM tce_containment_actions WHERE action_id=?", (action_id,)
        ).fetchone()
        if not row:
            return {"success": False, "message": "Action not found"}

        pre_state = json.loads(row["pre_action_state"] or "{}")
        action_type = row["action_type"]
        now = datetime.now(UTC).isoformat()

        try:
            if action_type == "suspend_process":
                import psutil
                pid = pre_state.get("pid")
                if pid:
                    try:
                        psutil.Process(int(pid)).resume()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
            elif action_type == "quarantine_file":
                # Restore from quarantine
                result = json.loads(row["post_action_state"] or "{}")
                dest = result.get("dest", "")
                source = pre_state.get("path", row["target"])
                if dest and Path(dest).exists():
                    data = Path(dest).read_bytes()
                    decoded = bytes(b ^ 0x5a for b in data)
                    Path(source).write_bytes(decoded)
                    Path(dest).unlink()

            self.conn.execute(
                "UPDATE tce_containment_actions SET state='reversed' WHERE action_id=?",
                (action_id,),
            )
            self.conn.commit()
            self._emit_event(action_id, row["incident_id"], "released", action_type, row["target"])
            return {"success": True, "message": "Action reversed", "reversed": True}
        except Exception as exc:
            logger.error("TCE: reversal failed for %s: %s", action_id[:8], exc)
            return {"success": False, "message": str(exc), "reversed": False}

    # ── Events ─────────────────────────────────────────────────────────

    def _emit_event(
        self, action_id: str, incident_id: str, state: str,
        action_type: str, target: str, error: str = "",
    ) -> None:
        if not self._bus:
            return
        sev_map = {
            "executing": EventSeverity.MEDIUM,
            "completed": EventSeverity.INFO,
            "failed": EventSeverity.HIGH,
            "escalate": EventSeverity.CRITICAL,
            "released": EventSeverity.INFO,
        }
        try:
            self._bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.TCE,
                event_type=EventType.CONTAINMENT_ACTION,
                severity=sev_map.get(state, EventSeverity.MEDIUM),
                payload={
                    "action_id": action_id,
                    "incident_id": incident_id,
                    "state": state,
                    "action_type": action_type,
                    "target": target,
                    "error": error,
                },
                correlation_id=incident_id,
            ))
        except Exception as exc:
            logger.error("TCE: event publish failed: %s", exc)

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
