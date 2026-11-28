"""UDL Subsystem 5 — Identity & Session Protection (ISP).

Monitors authentication events, active sessions, and privilege changes
using OS-native APIs and psutil. Detects brute-force attempts, credential
exposure, and privilege escalation. NEVER stores plaintext credentials.
"""

from __future__ import annotations

import getpass
import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil
from pydantic import BaseModel, Field

from udl.events.bus import EventBus
from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.store import PolicyStore

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS isp_auth_events (
    event_id    TEXT PRIMARY KEY,
    identity    TEXT NOT NULL DEFAULT '',
    method      TEXT NOT NULL DEFAULT 'unknown',
    outcome     TEXT NOT NULL DEFAULT 'unknown',
    source      TEXT NOT NULL DEFAULT '',
    timestamp   TEXT NOT NULL,
    details     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_iae_identity ON isp_auth_events(identity);
CREATE INDEX IF NOT EXISTS idx_iae_ts ON isp_auth_events(timestamp DESC);

CREATE TABLE IF NOT EXISTS isp_sessions (
    session_id    TEXT PRIMARY KEY,
    identity      TEXT NOT NULL DEFAULT '',
    token_ref     TEXT NOT NULL DEFAULT '',  -- reference hash, never plaintext
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL DEFAULT '',
    active        INTEGER NOT NULL DEFAULT 1,
    last_activity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_is_identity ON isp_sessions(identity);
CREATE INDEX IF NOT EXISTS idx_is_active ON isp_sessions(active) WHERE active = 1;

CREATE TABLE IF NOT EXISTS isp_findings (
    finding_id    TEXT PRIMARY KEY,
    finding_type  TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'medium',
    description   TEXT NOT NULL DEFAULT '',
    identity      TEXT NOT NULL DEFAULT '',
    evidence_source TEXT NOT NULL DEFAULT '',
    policy_rule   TEXT NOT NULL DEFAULT '',
    detected_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_if_severity ON isp_findings(severity);
"""

# Patterns that look like plaintext credentials in process arguments
_CRED_PATTERN = re.compile(
    r"(password|passwd|secret|api.?key|token|credential)"
    r"\s*[=:]\s*['\"]?([A-Za-z0-9+/=_-]{6,})['\"]?",
    re.I,
)

_BRUTE_FORCE_THRESHOLD = 5
_BRUTE_FORCE_WINDOW_S = 60


class AuthenticationObservation(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    identity: str = ""
    method: str = "unknown"
    outcome: str = "unknown"  # success, failure, locked
    source: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)


class IdentitySessionProtection:
    """ISP engine — identity, session, and privilege monitoring."""

    POLL_INTERVAL_S = 30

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
        self._running = False
        self._monitor_thread: threading.Thread | None = None
        self._failed_auth_times: dict[str, list[float]] = {}  # identity -> [timestamps]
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

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="isp-monitor"
        )
        self._monitor_thread.start()
        logger.info("ISP: identity monitoring started")

    def stop(self) -> None:
        self._running = False

    def _monitor_loop(self) -> None:
        while self._running:
            try:
                self.check_privilege_escalation()
                self.check_credential_exposure()
            except Exception as exc:
                logger.error("ISP: monitor loop failed: %s", exc)
            time.sleep(self.POLL_INTERVAL_S)

    # ── Authentication recording ───────────────────────────────────────

    def record_auth_event(self, obs: AuthenticationObservation) -> None:
        """Record an authentication event and check for brute-force patterns."""
        self.conn.execute(
            """INSERT INTO isp_auth_events
               (event_id, identity, method, outcome, source, timestamp, details)
               VALUES (?,?,?,?,?,?,?)""",
            (obs.event_id, obs.identity, obs.method, obs.outcome, obs.source,
             obs.timestamp.isoformat(), json.dumps(obs.details)),
        )
        self.conn.commit()

        # Track failures for brute-force detection
        if obs.outcome == "failure":
            now = time.time()
            self._failed_auth_times.setdefault(obs.identity, []).append(now)
            # Trim to window
            self._failed_auth_times[obs.identity] = [
                t for t in self._failed_auth_times[obs.identity]
                if (now - t) < _BRUTE_FORCE_WINDOW_S
            ]
            if len(self._failed_auth_times[obs.identity]) >= _BRUTE_FORCE_THRESHOLD:
                self._emit_finding(
                    finding_type="brute_force",
                    severity="high",
                    description=f"Brute force: {len(self._failed_auth_times[obs.identity])} failed attempts for {obs.identity} in {_BRUTE_FORCE_WINDOW_S}s",
                    identity=obs.identity,
                    evidence_source=f"auth_events:{obs.event_id}",
                    policy_rule="brute_force_threshold",
                )
                # Reset counter after alert
                self._failed_auth_times[obs.identity] = []

    # ── Privilege escalation detection ────────────────────────────────

    # Known system processes that run as SYSTEM/root legitimately
    _KNOWN_SYSTEM_PROCS = frozenset({
        "System", "smss.exe", "csrss.exe", "wininit.exe",
        "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
        "winlogon.exe", "fontdrvhost.exe", "audiodg.exe",
        "MsMpEng.exe", "NisSrv.exe", "WmiPrvSE.exe",
        "spoolsv.exe", "SearchIndexer.exe", "taskhostw.exe",
        # Linux/macOS kernel threads
        "kthreadd", "kworker", "ksoftirqd", "migration",
        "init", "systemd", "launchd",
    })

    def check_privilege_escalation(self) -> None:
        """Detect non-system processes running with elevated (SYSTEM/root) privileges.

        This is a heuristic. It flags processes running as SYSTEM/root
        that are not in the known-safe list. Emits ISP findings for
        unexpected privilege elevation.
        """
        try:
            for proc in psutil.process_iter(["pid", "name", "username", "ppid"]):
                try:
                    info = proc.info
                    username = (info.get("username") or "").lower()
                    proc_name = info.get("name") or ""
                    pid = info.get("pid", 0)

                    # Check for SYSTEM/root elevation
                    is_elevated = username in (
                        "system", "root", "nt authority\\system",
                        "nt authority\\local service", "nt authority\\network service",
                    )
                    if not is_elevated:
                        continue
                    if proc_name in self._KNOWN_SYSTEM_PROCS:
                        continue

                    # Elevated process not in known-safe list — investigate parent
                    ppid = info.get("ppid")
                    parent_name = ""
                    if ppid:
                        try:
                            parent_name = psutil.Process(ppid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            parent_name = "unknown"

                    # Only flag if parent is NOT a known system process
                    if parent_name in self._KNOWN_SYSTEM_PROCS:
                        continue

                    self._emit_finding(
                        finding_type="privilege_escalation",
                        severity="high",
                        description=(
                            f"Non-standard elevated process: {proc_name} (pid={pid}) "
                            f"running as {info.get('username', username)}, "
                            f"parent={parent_name}(pid={ppid})"
                        ),
                        identity=proc_name,
                        evidence_source=f"process_monitor:pid={pid}",
                        policy_rule="privilege_escalation_detection",
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as exc:
            logger.debug("ISP: privilege check failed: %s", exc)

    # ── Credential exposure detection ─────────────────────────────────

    def check_credential_exposure(self) -> None:
        """Scan process arguments for plaintext credential patterns.

        NEVER stores the credential content — only records that a pattern
        was detected and which process had it.
        """
        try:
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    info = proc.info
                    # Try to get command line
                    cmdline = []
                    try:
                        cmdline = proc.cmdline()
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        continue

                    for arg in cmdline:
                        match = _CRED_PATTERN.search(arg)
                        if match:
                            # Record finding WITHOUT the credential value
                            self._emit_finding(
                                finding_type="credential_exposure",
                                severity="high",
                                description=f"Plaintext credential pattern detected in arguments of {info.get('name', 'unknown')}",
                                identity=info.get("name", ""),
                                evidence_source=f"process_args:pid={info.get('pid')}",
                                policy_rule="no_plaintext_credentials",
                            )
                            break  # One finding per process
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as exc:
            logger.debug("ISP: credential exposure check failed: %s", exc)

    # ── Session management ────────────────────────────────────────────

    def register_session(
        self,
        identity: str,
        token_ref: str,  # hash of token, never the token itself
        expires_at: str = "",
    ) -> str:
        """Register an active session. token_ref must be a hash, never plaintext."""
        session_id = str(uuid.uuid4())[:16]
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """INSERT INTO isp_sessions
               (session_id, identity, token_ref, created_at, expires_at, active, last_activity)
               VALUES (?,?,?,?,?,?,?)""",
            (session_id, identity, token_ref, now, expires_at, 1, now),
        )
        self.conn.commit()
        return session_id

    def end_session(self, session_id: str) -> None:
        """Mark a session as ended."""
        self.conn.execute(
            "UPDATE isp_sessions SET active=0, last_activity=? WHERE session_id=?",
            (datetime.now(UTC).isoformat(), session_id),
        )
        self.conn.commit()

    def get_active_sessions(self) -> list[dict[str, Any]]:
        """Return sessions that are marked active AND have not passed their expiry time."""
        now_iso = datetime.now(UTC).isoformat()
        rows = self.conn.execute(
            """SELECT * FROM isp_sessions
               WHERE active=1
               AND (expires_at = '' OR expires_at >= ?)
               ORDER BY created_at DESC""",
            (now_iso,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_expired_sessions(self) -> list[dict[str, Any]]:
        """Return sessions that are still marked active but have passed their expiry time.

        These should be treated as invalid by callers. ISP surfaces them so
        the session cleanup logic or USR incident workflow can act on them.
        """
        now_iso = datetime.now(UTC).isoformat()
        rows = self.conn.execute(
            """SELECT * FROM isp_sessions
               WHERE active=1
               AND expires_at != ''
               AND expires_at < ?
               ORDER BY created_at DESC""",
            (now_iso,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Findings ──────────────────────────────────────────────────────

    def _emit_finding(
        self,
        finding_type: str,
        severity: str,
        description: str,
        identity: str = "",
        evidence_source: str = "",
        policy_rule: str = "",
    ) -> None:
        finding_id = str(uuid.uuid4())[:16]
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """INSERT INTO isp_findings
               (finding_id, finding_type, severity, description, identity,
                evidence_source, policy_rule, detected_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (finding_id, finding_type, severity, description, identity,
             evidence_source, policy_rule, now),
        )
        self.conn.commit()

        if self._bus:
            sev = EventSeverity(severity) if severity in [s.value for s in EventSeverity] else EventSeverity.MEDIUM
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ISP,
                    event_type=EventType.IDENTITY_FINDING,
                    severity=sev,
                    payload={
                        "finding_id": finding_id,
                        "finding_type": finding_type,
                        "description": description,
                        "identity": identity,
                        "evidence_source": evidence_source,
                        "policy_rule": policy_rule,
                    },
                    correlation_id=identity,
                ))
            except Exception as exc:
                logger.error("ISP: event publish failed: %s", exc)

    def get_findings(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM isp_findings ORDER BY detected_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
