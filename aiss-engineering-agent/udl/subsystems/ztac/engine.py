"""UDL Subsystem 1 — Zero-Trust Access Control (ZTAC).

Evaluates every access request against context and policy before
permitting access to any ProtectedResource. Default-deny: no policy
match means DENY. Writes AccessAuditRecord for every decision.

Uses psutil for ProcessContext, OS-native identity APIs for IdentityContext,
and the UDL PolicyStore for policy evaluation (OPA-backed).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil
from pydantic import BaseModel, Field

from udl.events.bus import EventBus
from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.store import PolicyStore
from udl.policy.models import PolicyDecisionType, PolicyRequest

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ztac_protected_resources (
    resource_id    TEXT PRIMARY KEY,
    path           TEXT NOT NULL,
    resource_type  TEXT NOT NULL DEFAULT 'file',
    sensitivity    TEXT NOT NULL DEFAULT 'internal',
    registered_at  TEXT NOT NULL,
    metadata       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_zpr_path ON ztac_protected_resources(path);

CREATE TABLE IF NOT EXISTS ztac_access_audit (
    audit_id       TEXT PRIMARY KEY,
    request_id     TEXT NOT NULL,
    subject_identity TEXT NOT NULL DEFAULT '',
    resource_path  TEXT NOT NULL,
    decision       TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    process_pid    INTEGER,
    process_name   TEXT NOT NULL DEFAULT '',
    process_path   TEXT NOT NULL DEFAULT '',
    process_hash   TEXT NOT NULL DEFAULT '',
    parent_pid     INTEGER,
    timestamp      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_zaa_resource ON ztac_access_audit(resource_path);
CREATE INDEX IF NOT EXISTS idx_zaa_decision ON ztac_access_audit(decision);
CREATE INDEX IF NOT EXISTS idx_zaa_ts ON ztac_access_audit(timestamp DESC);
"""


class ProcessContext(BaseModel):
    pid: int
    name: str = ""
    exe_path: str = ""
    exe_hash: str = ""
    parent_pid: int | None = None
    start_time: str = ""
    username: str = ""


class IdentityContext(BaseModel):
    username: str = ""
    uid: int | None = None
    groups: list[str] = Field(default_factory=list)
    auth_method: str = "unknown"


class AccessRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    subject_pid: int = 0
    subject_identity: str = ""
    resource_path: str = ""
    access_type: str = "read"  # read, write, execute, delete
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AccessAuditRecord(BaseModel):
    audit_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:20])
    request_id: str = ""
    subject_identity: str = ""
    resource_path: str = ""
    decision: str = ""
    reason: str = ""
    process_pid: int | None = None
    process_name: str = ""
    process_path: str = ""
    process_hash: str = ""
    parent_pid: int | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _hash_exe(path: str) -> str:
    """SHA-256 hash the first 4MB of an executable for identity verification."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            h.update(f.read(4 * 1024 * 1024))
        return h.hexdigest()[:32]
    except (OSError, PermissionError):
        return ""


def _collect_process_context(pid: int) -> ProcessContext:
    """Gather ProcessContext from psutil. Treated as untrusted input."""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            exe = ""
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
            parent = None
            try:
                parent = proc.ppid()
            except Exception:
                pass
            uname = ""
            try:
                uname = proc.username()
            except Exception:
                pass
            create_time = ""
            try:
                create_time = datetime.fromtimestamp(proc.create_time(), tz=UTC).isoformat()
            except Exception:
                pass
            return ProcessContext(
                pid=pid,
                name=proc.name() or "",
                exe_path=exe,
                exe_hash=_hash_exe(exe) if exe else "",
                parent_pid=parent,
                start_time=create_time,
                username=uname,
            )
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ProcessContext(pid=pid)


class ZeroTrustAccessControl:
    """ZTAC engine — default-deny access control for protected resources."""

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
        udl_store: Any = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
        self._udl_store = udl_store  # shared UDLStore — avoids per-call connection leak
        self._conn: sqlite3.Connection | None = None
        self._registered_hashes: dict[str, str] = {}  # exe_path -> expected_hash
        self._init_db()
        # Phase 6: context-aware rule engine
        from udl.subsystems.ztac.policy_rules import ZTACRuleEngine
        self._rule_engine = ZTACRuleEngine(self._db_path)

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

    # ── Protected resource management ────────────────────────────────

    def register_resource(
        self,
        path: str,
        resource_type: str = "file",
        sensitivity: str = "internal",
        expected_exe_hash: str = "",
    ) -> str:
        """Register a ProtectedResource. Returns resource_id."""
        resource_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT OR REPLACE INTO ztac_protected_resources
               (resource_id, path, resource_type, sensitivity, registered_at, metadata)
               VALUES (?,?,?,?,?,?)""",
            (
                resource_id, path, resource_type, sensitivity,
                datetime.now(UTC).isoformat(),
                json.dumps({"expected_exe_hash": expected_exe_hash}),
            ),
        )
        self.conn.commit()
        if expected_exe_hash:
            self._registered_hashes[path] = expected_exe_hash
        logger.info("ZTAC: registered resource %s (%s)", path, sensitivity)
        return resource_id

    def get_resources(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM ztac_protected_resources ORDER BY path"
        ).fetchall()
        return [dict(r) for r in rows]

    def is_protected(self, path: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM ztac_protected_resources WHERE path=?", (path,)
        ).fetchone()
        return row is not None

    # ── Access evaluation ─────────────────────────────────────────────

    def evaluate(self, request: AccessRequest) -> dict[str, Any]:
        """Evaluate an AccessRequest. Default-deny if no policy permits.

        Returns a dict with keys: allowed (bool), decision, reason, audit_id.
        """
        # 1. Collect process context
        proc_ctx = _collect_process_context(request.subject_pid) if request.subject_pid else ProcessContext(pid=0)

        # 2. Check emergency stop (use shared UDLStore — no per-call connection)
        if self._udl_store is not None:
            try:
                if self._udl_store.is_emergency_stop_active():
                    decision = "deny"
                    reason = "Emergency stop active — all access denied"
                    self._write_audit(request, proc_ctx, decision, reason)
                    return {"allowed": False, "decision": decision, "reason": reason}
            except Exception:
                pass

        # 3. Check if resource is protected
        if not self.is_protected(request.resource_path):
            # Not in registry → allow (not a protected resource)
            audit = self._write_audit(request, proc_ctx, "allow", "Resource not in protected registry")
            return {"allowed": True, "decision": "allow", "reason": "Not a protected resource", "audit_id": audit}

        # 4. Verify executable hash if we have a registered hash
        if proc_ctx.exe_path and proc_ctx.exe_path in self._registered_hashes:
            expected = self._registered_hashes[proc_ctx.exe_path]
            if expected and proc_ctx.exe_hash != expected:
                reason = f"Executable hash mismatch for {proc_ctx.exe_path[:40]}"
                audit = self._write_audit(request, proc_ctx, "deny", reason)
                self._emit_event(request, proc_ctx, "deny", reason, EventSeverity.HIGH)
                return {"allowed": False, "decision": "deny", "reason": reason, "audit_id": audit}

        # 5. Phase 6: context-aware rule engine evaluation (before PolicyStore)
        rule_decision = self._rule_engine.evaluate(
            resource_path=request.resource_path,
            identity=request.subject_identity or proc_ctx.username,
            process_name=proc_ctx.name,
            exe_path=proc_ctx.exe_path,
            exe_hash=proc_ctx.exe_hash,
            parent_name="",
        )
        if rule_decision == "deny":
            reason = f"ZTAC rule denied access for identity='{request.subject_identity or proc_ctx.username}', process='{proc_ctx.name}'"
            audit = self._write_audit(request, proc_ctx, "deny", reason)
            self._emit_event(request, proc_ctx, "deny", reason, EventSeverity.HIGH)
            return {"allowed": False, "decision": "deny", "reason": reason, "audit_id": audit}
        elif rule_decision == "allow":
            reason = f"ZTAC rule explicitly allowed access"
            audit = self._write_audit(request, proc_ctx, "allow", reason)
            return {"allowed": True, "decision": "allow", "reason": reason, "audit_id": audit}

        # 6. PolicyStore evaluation
        if self._policy:
            policy_req = PolicyRequest(
                subsystem=SubsystemID.ZTAC.value,
                action_type=f"access_{request.access_type}",
                target=request.resource_path,
                context={
                    "pid": request.subject_pid,
                    "identity": request.subject_identity,
                    "exe_path": proc_ctx.exe_path,
                },
                risk_level="low",
            )
            policy_dec = self._policy.evaluate(policy_req)
            if policy_dec.decision == PolicyDecisionType.ALLOW:
                audit = self._write_audit(request, proc_ctx, "allow", policy_dec.reason)
                return {"allowed": True, "decision": "allow", "reason": policy_dec.reason, "audit_id": audit}
            elif policy_dec.decision == PolicyDecisionType.DENY:
                audit = self._write_audit(request, proc_ctx, "deny", policy_dec.reason)
                self._emit_event(request, proc_ctx, "deny", policy_dec.reason, EventSeverity.HIGH)
                return {"allowed": False, "decision": "deny", "reason": policy_dec.reason, "audit_id": audit}
            else:
                # REQUIRE_APPROVAL / ESCALATE → deny pending approval
                audit = self._write_audit(request, proc_ctx, "pending_approval", policy_dec.reason)
                return {"allowed": False, "decision": "pending_approval", "reason": policy_dec.reason, "audit_id": audit}

        # 7. Default deny — no policy, protected resource
        reason = "Default deny: no policy explicitly permits this access"
        audit = self._write_audit(request, proc_ctx, "deny", reason)
        self._emit_event(request, proc_ctx, "deny", reason, EventSeverity.HIGH)
        return {"allowed": False, "decision": "deny", "reason": reason, "audit_id": audit}

    # ── Audit ─────────────────────────────────────────────────────────

    def _write_audit(
        self,
        request: AccessRequest,
        proc_ctx: ProcessContext,
        decision: str,
        reason: str,
    ) -> str:
        record = AccessAuditRecord(
            request_id=request.request_id,
            subject_identity=request.subject_identity or proc_ctx.username,
            resource_path=request.resource_path,
            decision=decision,
            reason=reason,
            process_pid=proc_ctx.pid,
            process_name=proc_ctx.name,
            process_path=proc_ctx.exe_path,
            process_hash=proc_ctx.exe_hash,
            parent_pid=proc_ctx.parent_pid,
        )
        try:
            self.conn.execute(
                """INSERT INTO ztac_access_audit
                   (audit_id, request_id, subject_identity, resource_path,
                    decision, reason, process_pid, process_name, process_path,
                    process_hash, parent_pid, timestamp)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    record.audit_id, record.request_id, record.subject_identity,
                    record.resource_path, record.decision, record.reason,
                    record.process_pid, record.process_name, record.process_path,
                    record.process_hash, record.parent_pid,
                    record.timestamp.isoformat(),
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("ZTAC: audit write failed: %s", exc)
        return record.audit_id

    def get_audit_trail(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM ztac_access_audit ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Phase 6: rule engine access ─────────────────────────────────────

    @property
    def rule_engine(self):
        """Access the ZTACRuleEngine for context-aware access rules."""
        return self._rule_engine

    # ── Event publishing ──────────────────────────────────────────────

    def _emit_event(
        self,
        request: AccessRequest,
        proc_ctx: ProcessContext,
        decision: str,
        reason: str,
        severity: EventSeverity,
    ) -> None:
        if not self._bus:
            return
        try:
            self._bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ZTAC,
                event_type=EventType.ACCESS_DENIED,
                severity=severity,
                payload={
                    "request_id": request.request_id,
                    "subject_identity": request.subject_identity,
                    "resource_path": request.resource_path,
                    "access_type": request.access_type,
                    "decision": decision,
                    "reason": reason,
                    "process_name": proc_ctx.name,
                    "pid": proc_ctx.pid,
                },
                correlation_id=request.request_id,
            ))
        except Exception as exc:
            logger.error("ZTAC: event publish failed: %s", exc)

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
        if hasattr(self, "_rule_engine") and self._rule_engine is not None:
            self._rule_engine.close()
