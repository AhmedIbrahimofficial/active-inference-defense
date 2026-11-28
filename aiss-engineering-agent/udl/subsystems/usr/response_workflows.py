"""UDL Response Workflow Engine (Phase 5 deepening).

Implements the previously-dead udl_response_workflows table with a real
multi-stage workflow state machine for security incidents.

Workflow stages (not all stages are mandatory for every incident):
    INITIATED → TRIAGED → CONTAINED → REMEDIATED → VERIFIED → CLOSED
                                                    ↘
                                                 ESCALATED

Each transition is recorded with a timestamp and actor. Workflows are
persisted in udl_response_workflows and can be queried via USR.

Design constraints:
- No autonomous destructive actions — workflow records intent and gates
  human or policy-approved containment.
- Each stage transition is auditable.
- Failed containment transitions to ESCALATED, not silently back to previous.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)

# Valid stage transitions
_TRANSITIONS: dict[str, frozenset[str]] = {
    "initiated":   frozenset({"triaged", "escalated"}),
    "triaged":     frozenset({"contained", "escalated"}),
    "contained":   frozenset({"remediated", "escalated"}),
    "remediated":  frozenset({"verified", "escalated"}),
    "verified":    frozenset({"closed"}),
    "escalated":   frozenset({"triaged", "closed"}),
    "closed":      frozenset(),
}


class WorkflowStage(str, Enum):
    INITIATED  = "initiated"
    TRIAGED    = "triaged"
    CONTAINED  = "contained"
    REMEDIATED = "remediated"
    VERIFIED   = "verified"
    ESCALATED  = "escalated"
    CLOSED     = "closed"


class WorkflowError(RuntimeError):
    """Invalid workflow state transition."""


class ResponseWorkflowEngine:
    """Manages incident response workflows persisted in udl_response_workflows.

    Each incident can have at most one active workflow. The engine enforces
    valid stage transitions and writes an immutable audit entry for each.
    """

    def __init__(self, udl_store: Any) -> None:
        self._store = udl_store

    # ── Workflow creation ─────────────────────────────────────────────

    def create_workflow(
        self,
        incident_id: str,
        actor: str = "udl_usr",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Create an INITIATED workflow for the given incident.

        Returns the workflow_id.
        """
        workflow_id = str(uuid.uuid4())[:20]
        now = datetime.now(UTC).isoformat()
        actions: list[dict[str, Any]] = [
            {"stage": "initiated", "actor": actor, "at": now, "note": "Workflow created"},
        ]
        with self._store._lock:
            self._store.conn.execute(
                """INSERT INTO udl_response_workflows
                   (workflow_id, incident_id, state, actions, created_at, updated_at, metadata)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    workflow_id, incident_id, WorkflowStage.INITIATED.value,
                    json.dumps(actions), now, now,
                    json.dumps(metadata or {}),
                ),
            )
            self._store.conn.commit()
        logger.info("Workflow %s created for incident %s", workflow_id[:8], incident_id[:8])
        return workflow_id

    # ── Stage transition ──────────────────────────────────────────────

    def advance(
        self,
        workflow_id: str,
        to_stage: WorkflowStage,
        actor: str = "udl_usr",
        note: str = "",
    ) -> dict[str, Any]:
        """Advance workflow to the next stage.

        Returns the updated workflow record.
        Raises WorkflowError on invalid transitions.
        """
        with self._store._lock:
            row = self._store.conn.execute(
                "SELECT * FROM udl_response_workflows WHERE workflow_id=?",
                (workflow_id,),
            ).fetchone()
            if not row:
                raise WorkflowError(f"Workflow {workflow_id} not found")

            current = row["state"]
            allowed = _TRANSITIONS.get(current, frozenset())
            if to_stage.value not in allowed:
                raise WorkflowError(
                    f"Invalid transition: {current} → {to_stage.value}. "
                    f"Allowed: {sorted(allowed)}"
                )

            now = datetime.now(UTC).isoformat()
            actions = json.loads(row["actions"] or "[]")
            actions.append({
                "stage": to_stage.value,
                "actor": actor,
                "at": now,
                "note": note,
            })
            self._store.conn.execute(
                """UPDATE udl_response_workflows
                   SET state=?, actions=?, updated_at=?
                   WHERE workflow_id=?""",
                (to_stage.value, json.dumps(actions), now, workflow_id),
            )
            self._store.conn.commit()

        logger.info(
            "Workflow %s: %s → %s (actor=%s)",
            workflow_id[:8], current, to_stage.value, actor,
        )
        return self.get_workflow(workflow_id)

    # ── Query ─────────────────────────────────────────────────────────

    def get_workflow(self, workflow_id: str) -> dict[str, Any] | None:
        with self._store._lock:
            row = self._store.conn.execute(
                "SELECT * FROM udl_response_workflows WHERE workflow_id=?",
                (workflow_id,),
            ).fetchone()
        if not row:
            return None
        entry = dict(row)
        entry["actions"] = json.loads(entry.get("actions") or "[]")
        entry["metadata"] = json.loads(entry.get("metadata") or "{}")
        return entry

    def get_workflows_for_incident(self, incident_id: str) -> list[dict[str, Any]]:
        with self._store._lock:
            rows = self._store.conn.execute(
                "SELECT * FROM udl_response_workflows WHERE incident_id=? ORDER BY created_at DESC",
                (incident_id,),
            ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["actions"] = json.loads(entry.get("actions") or "[]")
            entry["metadata"] = json.loads(entry.get("metadata") or "{}")
            results.append(entry)
        return results

    def get_active_workflows(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return workflows that are not yet CLOSED."""
        with self._store._lock:
            rows = self._store.conn.execute(
                """SELECT * FROM udl_response_workflows
                   WHERE state != 'closed'
                   ORDER BY updated_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["actions"] = json.loads(entry.get("actions") or "[]")
            entry["metadata"] = json.loads(entry.get("metadata") or "{}")
            results.append(entry)
        return results
