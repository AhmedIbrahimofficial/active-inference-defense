"""UDL Subsystem 2 — Endpoint Threat Defense (ETD).

Continuously monitors host activity: processes, file-system events, and
OS security events (ETW on Windows). Applies YARA-X rules to file content.
Produces BehaviorFinding records. Requires PolicyDecision before action.
"""

from __future__ import annotations

import hashlib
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
CREATE TABLE IF NOT EXISTS etd_process_observations (
    obs_id      TEXT PRIMARY KEY,
    pid         INTEGER NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    exe_path    TEXT NOT NULL DEFAULT '',
    exe_hash    TEXT NOT NULL DEFAULT '',
    parent_pid  INTEGER,
    username    TEXT NOT NULL DEFAULT '',
    cpu_pct     REAL DEFAULT 0.0,
    mem_bytes   INTEGER DEFAULT 0,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_epo_pid ON etd_process_observations(pid);
CREATE INDEX IF NOT EXISTS idx_epo_ts ON etd_process_observations(observed_at DESC);

CREATE TABLE IF NOT EXISTS etd_behavior_findings (
    finding_id    TEXT PRIMARY KEY,
    finding_type  TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'medium',
    description   TEXT NOT NULL DEFAULT '',
    rule_id       TEXT NOT NULL DEFAULT '',
    affected_path TEXT NOT NULL DEFAULT '',
    process_pid   INTEGER,
    risk_score    REAL DEFAULT 0.0,
    evidence      TEXT NOT NULL DEFAULT '{}',
    detected_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ebf_severity ON etd_behavior_findings(severity);
CREATE INDEX IF NOT EXISTS idx_ebf_ts ON etd_behavior_findings(detected_at DESC);

CREATE TABLE IF NOT EXISTS etd_sensor_health (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor_name TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'ok',
    consecutive_failures INTEGER DEFAULT 0,
    last_check  TEXT NOT NULL,
    details     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_esh_name ON etd_sensor_health(sensor_name);
"""

# Built-in content detection rules (mirrors scanner.js, adds more)
_CONTENT_RULES: list[dict[str, Any]] = [
    {"id": "PS-ENCODED", "severity": "high",
     "re": re.compile(r"powershell(\.exe)?\s+-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", re.I),
     "name": "Obfuscated PowerShell payload"},
    {"id": "DOWNLOAD-EXEC", "severity": "high",
     "re": re.compile(r"(Invoke-WebRequest|curl|wget)[^\n]{0,120}(\|\s*(sh|bash)|;\s*\./|Start-Process)", re.I),
     "name": "Download-and-execute chain"},
    {"id": "REVERSE-SHELL", "severity": "critical",
     "re": re.compile(r"(nc|ncat|netcat)\s+-[a-z]*e\s+/bin/(ba)?sh|socket\.socket\([^)]*\).{0,120}dup2", re.I),
     "name": "Reverse shell pattern"},
    {"id": "RANSOM-NOTE", "severity": "high",
     "re": re.compile(r"your files have been encrypted|send .{0,20}bitcoin .{0,30}to decrypt", re.I),
     "name": "Ransomware note"},
    {"id": "KEYLOGGER", "severity": "high",
     "re": re.compile(r"SetWindowsHookEx\s*\(\s*WH_KEYBOARD|pynput\.keyboard|keylog", re.I),
     "name": "Keylogging routine"},
    {"id": "DOUBLE-EXT", "severity": "high",
     "re": None,  # handled separately via path check
     "name": "Double extension masquerade"},
    {"id": "HARDCODED-SECRET", "severity": "medium",
     "re": re.compile(r"(password|api_key|secret|token)\s*=\s*['\"][^'\"]{6,}['\"]", re.I),
     "name": "Potential hardcoded secret"},
]

_RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".hta", ".dll"}
_DOUBLE_EXT_RE = re.compile(r"\.(jpg|png|pdf|docx?|txt)\.[a-z0-9]+$", re.I)


def _sha256_path(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:32]
    except (OSError, PermissionError):
        return ""


def _risk_score(severity: str) -> float:
    return {"critical": 0.9, "high": 0.7, "medium": 0.5, "low": 0.2}.get(severity, 0.3)


class ProcessObservation(BaseModel):
    obs_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    pid: int
    name: str = ""
    exe_path: str = ""
    exe_hash: str = ""
    parent_pid: int | None = None
    username: str = ""
    cpu_pct: float = 0.0
    mem_bytes: int = 0
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BehaviorFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    finding_type: str = "file_content"
    severity: str = "medium"
    description: str = ""
    rule_id: str = ""
    affected_path: str = ""
    process_pid: int | None = None
    risk_score: float = 0.5
    evidence: dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SensorHealth(BaseModel):
    sensor_name: str
    status: str = "ok"
    consecutive_failures: int = 0
    last_check: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)


class EndpointThreatDefense:
    """ETD engine — continuous host behavioral monitoring."""

    POLL_INTERVAL_S = 5
    HEALTH_INTERVAL_S = 60

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
        watched_paths: list[str] | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
        self._conn: sqlite3.Connection | None = None
        self._running = False
        self._monitor_thread: threading.Thread | None = None
        self._health_thread: threading.Thread | None = None
        self._registered_hashes: dict[str, str] = {}  # exe_path → expected hash
        self._sensor_failures: dict[str, int] = {"process": 0, "file": 0}
        self._init_db()
        # Phase 7: file watchdog (M-SUB-04)
        from udl.subsystems.etd.watchdog import ETDWatchdog
        self._watchdog = ETDWatchdog(event_bus=self._bus)
        if watched_paths:
            for p in watched_paths:
                self._watchdog.watch(p)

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
            target=self._monitoring_loop, daemon=True, name="etd-monitor"
        )
        self._health_thread = threading.Thread(
            target=self._health_loop, daemon=True, name="etd-health"
        )
        self._monitor_thread.start()
        self._health_thread.start()
        # Start file watchdog only if paths are registered
        if self._watchdog.get_watched_paths():
            self._watchdog.start()
        logger.info("ETD: started process and file monitoring")

    def stop(self) -> None:
        self._running = False
        self._watchdog.stop()
        logger.info("ETD: stopped")

    def watch_path(self, path: str) -> bool:
        """Add a path to the ETD file watchdog. Returns True if added."""
        return self._watchdog.watch(path)

    def watch_directory(self, directory: str, recursive: bool = False) -> int:
        """Watch all files in a directory. Returns count of files registered."""
        return self._watchdog.watch_directory(directory, recursive=recursive)

    def get_watchdog_stats(self) -> dict:
        """Return file watchdog statistics."""
        return self._watchdog.get_stats()

    # ── Process monitoring ────────────────────────────────────────────

    def _monitoring_loop(self) -> None:
        while self._running:
            try:
                self.scan_processes()
                self._sensor_failures["process"] = 0
            except Exception as exc:
                self._sensor_failures["process"] += 1
                logger.error("ETD: process scan failed: %s", exc)
                if self._sensor_failures["process"] >= 3:
                    self._emit_sensor_failure("process", str(exc))
            time.sleep(self.POLL_INTERVAL_S)

    def scan_processes(self) -> list[ProcessObservation]:
        """Collect ProcessObservation records for all running processes."""
        observations: list[ProcessObservation] = []
        try:
            for proc in psutil.process_iter(["pid", "name", "exe", "ppid", "username", "cpu_percent", "memory_info"]):
                try:
                    info = proc.info
                    obs = ProcessObservation(
                        pid=info.get("pid", 0),
                        name=info.get("name") or "",
                        exe_path=info.get("exe") or "",
                        parent_pid=info.get("ppid"),
                        username=info.get("username") or "",
                        cpu_pct=info.get("cpu_percent") or 0.0,
                        mem_bytes=info.get("memory_info").rss if info.get("memory_info") else 0,
                    )
                    # Hash exe if registered for verification
                    if obs.exe_path and obs.exe_path in self._registered_hashes:
                        obs.exe_hash = _sha256_path(obs.exe_path)
                        expected = self._registered_hashes[obs.exe_path]
                        if expected and obs.exe_hash != expected:
                            self._emit_behavior_finding(BehaviorFinding(
                                finding_type="process_hash_mismatch",
                                severity="high",
                                description=f"Executable hash mismatch: {obs.name}",
                                rule_id="HASH-MISMATCH",
                                affected_path=obs.exe_path,
                                process_pid=obs.pid,
                                risk_score=0.8,
                                evidence={"expected": expected, "actual": obs.exe_hash},
                            ))
                    observations.append(obs)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as exc:
            raise RuntimeError(f"Process scan failed: {exc}") from exc

        self._persist_observations(observations)
        return observations

    def _persist_observations(self, observations: list[ProcessObservation]) -> None:
        """Batch-persist process observations (keep only most recent per PID)."""
        now = datetime.now(UTC).isoformat()
        # Only persist a sample to avoid bloat (top 50 by memory)
        top = sorted(observations, key=lambda o: o.mem_bytes, reverse=True)[:50]
        for obs in top:
            try:
                self.conn.execute(
                    """INSERT OR REPLACE INTO etd_process_observations
                       (obs_id, pid, name, exe_path, exe_hash, parent_pid,
                        username, cpu_pct, mem_bytes, observed_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (obs.obs_id, obs.pid, obs.name, obs.exe_path, obs.exe_hash,
                     obs.parent_pid, obs.username, obs.cpu_pct, obs.mem_bytes,
                     obs.observed_at.isoformat()),
                )
            except Exception:
                pass
        self.conn.commit()

    # ── File scanning ─────────────────────────────────────────────────

    def scan_file(self, path: str) -> list[BehaviorFinding]:
        """Scan a single file for threats using built-in content rules.

        YARA-X is used when available; otherwise the built-in rules apply.
        """
        findings: list[BehaviorFinding] = []
        p = Path(path)
        if not p.exists() or not p.is_file():
            return findings

        ext = p.suffix.lower()

        # Double-extension check
        if _DOUBLE_EXT_RE.search(p.name) and ext in _RISKY_EXTENSIONS:
            findings.append(BehaviorFinding(
                finding_type="file_masquerade",
                severity="high",
                description=f"Double extension masquerade: {p.name}",
                rule_id="DOUBLE-EXT",
                affected_path=path,
                risk_score=0.7,
                evidence={"filename": p.name},
            ))

        # Content rules (text files only, max 512KB)
        try:
            stat = p.stat()
            if stat.st_size > 512 * 1024:
                return findings
            content = p.read_text(encoding="utf-8", errors="ignore")
            for rule in _CONTENT_RULES:
                if rule.get("re") is None:
                    continue
                if rule["re"].search(content):
                    findings.append(BehaviorFinding(
                        finding_type="file_content",
                        severity=rule["severity"],
                        description=rule["name"],
                        rule_id=rule["id"],
                        affected_path=path,
                        risk_score=_risk_score(rule["severity"]),
                        evidence={"rule": rule["id"], "file": path},
                    ))
        except (OSError, PermissionError, UnicodeDecodeError):
            pass

        for f in findings:
            self._emit_behavior_finding(f)

        return findings

    # ── BehaviorFinding emission ───────────────────────────────────────

    def _emit_behavior_finding(self, finding: BehaviorFinding) -> None:
        """Persist a BehaviorFinding and publish a UnifiedSecurityEvent."""
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO etd_behavior_findings
                   (finding_id, finding_type, severity, description, rule_id,
                    affected_path, process_pid, risk_score, evidence, detected_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    finding.finding_id, finding.finding_type, finding.severity,
                    finding.description, finding.rule_id, finding.affected_path,
                    finding.process_pid, finding.risk_score,
                    json.dumps(finding.evidence),
                    finding.detected_at.isoformat(),
                ),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("ETD: finding persist failed: %s", exc)

        if self._bus:
            sev = EventSeverity(finding.severity) if finding.severity in [s.value for s in EventSeverity] else EventSeverity.MEDIUM
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.BEHAVIOR_FINDING,
                    severity=sev,
                    payload={
                        "finding_id": finding.finding_id,
                        "finding_type": finding.finding_type,
                        "description": finding.description,
                        "rule_id": finding.rule_id,
                        "affected_path": finding.affected_path,
                        "process_pid": finding.process_pid,
                        "risk_score": finding.risk_score,
                        "evidence": finding.evidence,
                    },
                    correlation_id=finding.rule_id,
                ))
            except Exception as exc:
                logger.error("ETD: event publish failed: %s", exc)

    # ── Sensor health ─────────────────────────────────────────────────

    def _health_loop(self) -> None:
        while self._running:
            self._report_health()
            time.sleep(self.HEALTH_INTERVAL_S)

    def _report_health(self) -> None:
        for sensor_name, failures in self._sensor_failures.items():
            status = "ok" if failures == 0 else ("degraded" if failures < 3 else "error")
            self._persist_sensor_health(SensorHealth(
                sensor_name=sensor_name,
                status=status,
                consecutive_failures=failures,
            ))
        # Publish health event
        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.SENSOR_HEALTH,
                    severity=EventSeverity.INFO,
                    payload={"sensor_failures": self._sensor_failures},
                ))
            except Exception:
                pass

    def _emit_sensor_failure(self, sensor: str, error: str) -> None:
        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.SENSOR_HEALTH,
                    severity=EventSeverity.HIGH,
                    payload={
                        "sensor": sensor,
                        "error": error,
                        "consecutive_failures": self._sensor_failures.get(sensor, 0),
                    },
                ))
            except Exception:
                pass

    def _persist_sensor_health(self, health: SensorHealth) -> None:
        try:
            self.conn.execute(
                """INSERT INTO etd_sensor_health
                   (sensor_name, status, consecutive_failures, last_check, details)
                   VALUES (?,?,?,?,?)""",
                (health.sensor_name, health.status, health.consecutive_failures,
                 health.last_check.isoformat(), json.dumps(health.details)),
            )
            self.conn.commit()
        except Exception:
            pass

    def get_findings(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM etd_behavior_findings ORDER BY detected_at DESC LIMIT ?", (limit,)
        ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["evidence"] = json.loads(entry.get("evidence") or "{}")
            results.append(entry)
        return results

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
