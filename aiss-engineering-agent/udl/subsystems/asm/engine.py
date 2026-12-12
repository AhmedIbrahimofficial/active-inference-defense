"""UDL Subsystem 6 — Attack Surface Management (ASM).

Maintains inventory of installed software, running services, and host
configuration. Assesses against vulnerability databases (pip-audit, OSV)
and CIS Benchmarks. Read-only by default — no modifications without policy.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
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
CREATE TABLE IF NOT EXISTS asm_software_inventory (
    entry_id    TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'unknown',
    install_date TEXT NOT NULL DEFAULT '',
    last_scanned TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_asn_name ON asm_software_inventory(name);

CREATE TABLE IF NOT EXISTS asm_service_inventory (
    entry_id    TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'unknown',
    listen_addr TEXT NOT NULL DEFAULT '',
    listen_port INTEGER DEFAULT 0,
    pid         INTEGER,
    last_scanned TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_asi_name ON asm_service_inventory(name);

CREATE TABLE IF NOT EXISTS asm_vulnerability_findings (
    finding_id   TEXT PRIMARY KEY,
    cve_id       TEXT NOT NULL DEFAULT '',
    cvss_score   REAL DEFAULT 0.0,
    package_name TEXT NOT NULL,
    package_version TEXT NOT NULL DEFAULT '',
    data_source  TEXT NOT NULL DEFAULT 'pip-audit',
    severity     TEXT NOT NULL DEFAULT 'medium',
    detected_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_avf_pkg ON asm_vulnerability_findings(package_name);

CREATE TABLE IF NOT EXISTS asm_config_findings (
    finding_id   TEXT PRIMARY KEY,
    control_id   TEXT NOT NULL,
    control_name TEXT NOT NULL DEFAULT '',
    expected     TEXT NOT NULL DEFAULT '',
    observed     TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT 'medium',
    detected_at  TEXT NOT NULL
);
"""

SCAN_INTERVAL_S = 600  # 10 minutes


class AttackSurfaceManagement:
    """ASM engine — inventory, vulnerability, and configuration assessment."""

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
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._failed_event = threading.Event()
        self._worker_error = ""
        self._scan_thread: threading.Thread | None = None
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
        self._stop_event.clear()
        self._ready_event.clear()
        self._failed_event.clear()
        self._worker_error = ""
        self._scan_thread = threading.Thread(
            target=self._scan_loop, daemon=True, name="asm-scan"
        )
        self._scan_thread.start()
        logger.info("ASM: attack surface monitoring started")

    def stop(self) -> None:
        self._running = False
        self._stop_event.set()
        if self._scan_thread and self._scan_thread.is_alive():
            self._scan_thread.join(timeout=5)

    def wait_until_ready(self, timeout: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._ready_event.wait(timeout=0.1):
                return not self._failed_event.is_set() and bool(
                    self._scan_thread and self._scan_thread.is_alive()
                )
            if self._failed_event.is_set():
                return False
        return False

    @property
    def worker_error(self) -> str:
        return self._worker_error

    def _scan_loop(self) -> None:
        try:
            self.scan_all()
            self._ready_event.set()
            while self._running and not self._stop_event.wait(SCAN_INTERVAL_S):
                self.scan_all()
        except Exception as exc:
            self._worker_error = str(exc)
            self._failed_event.set()
            self._running = False
            logger.error("ASM: scan worker failed: %s", exc)

    def scan_all(self) -> dict[str, int]:
        """Run a full assessment cycle."""
        return {
            "software": self.scan_software(),
            "services": self.scan_services(),
            "vulnerabilities": self.run_pip_audit(),
            "config": self.scan_config(),
        }

    # ── Software inventory ────────────────────────────────────────────

    def scan_software(self) -> int:
        """Inventory installed Python packages via pip list.

        Uses INSERT OR REPLACE keyed on (name, source) rather than a new UUID
        per scan — prevents the table growing unboundedly with duplicate entries
        across scan cycles (D-HIGH-08 fix).
        """
        count = 0
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pip", "list", "--format=json"],
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode == 0:
                packages = json.loads(proc.stdout or "[]")
                now = datetime.now(UTC).isoformat()
                for pkg in packages:
                    name = pkg.get("name", "")
                    version = pkg.get("version", "")
                    if not name:
                        continue
                    # Check whether this (name, source) already exists
                    existing = self.conn.execute(
                        "SELECT entry_id FROM asm_software_inventory WHERE name=? AND source='pip'",
                        (name,),
                    ).fetchone()
                    if existing:
                        entry_id = existing["entry_id"]
                        self.conn.execute(
                            """UPDATE asm_software_inventory
                               SET version=?, last_scanned=?
                               WHERE entry_id=?""",
                            (version, now, entry_id),
                        )
                    else:
                        entry_id = str(uuid.uuid4())[:16]
                        self.conn.execute(
                            """INSERT INTO asm_software_inventory
                               (entry_id, name, version, source, install_date, last_scanned)
                               VALUES (?,?,?,?,?,?)""",
                            (entry_id, name, version, "pip", "", now),
                        )
                    count += 1
                self.conn.commit()
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError) as exc:
            logger.debug("ASM: pip list failed: %s", exc)
        except Exception as exc:
            logger.error("ASM: software scan failed: %s", exc)
        return count

    # ── Service inventory ──────────────────────────────────────────────

    def scan_services(self) -> int:
        """Inventory running services and listening ports."""
        count = 0
        now = datetime.now(UTC).isoformat()
        try:
            conns = psutil.net_connections(kind="tcp")
            seen: set[int] = set()
            for c in conns:
                if c.status != "LISTEN":
                    continue
                port = c.laddr.port if c.laddr else 0
                pid = c.pid or 0
                key = (port, pid)
                if key in seen:
                    continue
                seen.add(key)

                proc_name = ""
                if pid:
                    try:
                        proc_name = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                entry_id = str(uuid.uuid4())[:16]
                self.conn.execute(
                    """INSERT OR REPLACE INTO asm_service_inventory
                       (entry_id, name, status, listen_addr, listen_port, pid, last_scanned)
                       VALUES (?,?,?,?,?,?,?)""",
                    (entry_id, proc_name or f"port-{port}", "listening",
                     c.laddr.ip if c.laddr else "", port, pid, now),
                )
                count += 1
            self.conn.commit()
        except Exception as exc:
            logger.error("ASM: service scan failed: %s", exc)
        return count

    # ── Vulnerability assessment ──────────────────────────────────────

    def run_pip_audit(self) -> int:
        """Run pip-audit if available, record vulnerability findings."""
        if not shutil.which("pip-audit"):
            return 0

        count = 0
        try:
            proc = subprocess.run(
                ["pip-audit", "--format=json"],
                capture_output=True, text=True, timeout=60,
            )
            if proc.returncode == 0 and proc.stdout:
                data = json.loads(proc.stdout)
                deps = data.get("dependencies", [])
                now = datetime.now(UTC).isoformat()
                for dep in deps:
                    vulns = dep.get("vulns", [])
                    for vuln in vulns:
                        finding_id = str(uuid.uuid4())[:16]
                        cvss = 0.0
                        # Try to get CVSS from aliases or fix versions
                        severity = "high" if vuln.get("id", "").startswith("CVE-202") else "medium"
                        self.conn.execute(
                            """INSERT OR IGNORE INTO asm_vulnerability_findings
                               (finding_id, cve_id, cvss_score, package_name,
                                package_version, data_source, severity, detected_at)
                               VALUES (?,?,?,?,?,?,?,?)""",
                            (finding_id, vuln.get("id", ""), cvss,
                             dep.get("name", ""), dep.get("version", ""),
                             "pip-audit", severity, now),
                        )
                        count += 1
                        # Publish HIGH severity findings
                        if severity == "high":
                            self._emit_vuln_event(
                                vuln.get("id", ""), dep.get("name", ""),
                                dep.get("version", ""), cvss, "pip-audit"
                            )
                self.conn.commit()
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError) as exc:
            logger.debug("ASM: pip-audit failed: %s", exc)
        except Exception as exc:
            logger.error("ASM: pip-audit error: %s", exc)
        return count

    # ── Configuration assessment ───────────────────────────────────────

    def scan_config(self) -> int:
        """Assess host configuration against basic CIS-like controls."""
        count = 0
        now = datetime.now(UTC).isoformat()

        # Check 1: Is the firewall enabled? (Windows: check service)
        is_windows = platform.system() == "Windows"
        firewall_ok = True
        if is_windows:
            try:
                proc = subprocess.run(
                    ["netsh", "advfirewall", "show", "allprofiles", "state"],
                    capture_output=True, text=True, timeout=10,
                )
                firewall_ok = "ON" in (proc.stdout or "").upper()
            except Exception:
                pass

        if not firewall_ok:
            finding_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO asm_config_findings
                   (finding_id, control_id, control_name, expected, observed, severity, detected_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (finding_id, "CIS-9.1", "Firewall enabled",
                 "ON", "OFF or unknown", "high", now),
            )
            count += 1

        # Check 2: Running as non-root/admin
        is_admin = os.getuid() == 0 if hasattr(os, "getuid") else False
        if is_windows:
            try:
                import ctypes
                is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                pass

        if is_admin:
            finding_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO asm_config_findings
                   (finding_id, control_id, control_name, expected, observed, severity, detected_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (finding_id, "CIS-5.1", "Non-admin execution",
                 "Non-admin user", "Running as admin/root", "medium", now),
            )
            count += 1

        self.conn.commit()
        return count

    # ── Event publishing ──────────────────────────────────────────────

    def _emit_vuln_event(
        self, cve_id: str, package: str, version: str, cvss: float, source: str
    ) -> None:
        if not self._bus:
            return
        sev = EventSeverity.HIGH if cvss >= 7.0 else EventSeverity.MEDIUM
        try:
            self._bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ASM,
                event_type=EventType.VULNERABILITY_FOUND,
                severity=sev,
                payload={
                    "cve_id": cve_id,
                    "package_name": package,
                    "package_version": version,
                    "cvss_score": cvss,
                    "data_source": source,
                },
                correlation_id=cve_id,
            ))
        except Exception as exc:
            logger.error("ASM: event publish failed: %s", exc)

    # ── Query ─────────────────────────────────────────────────────────

    def get_software_inventory(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM asm_software_inventory ORDER BY name LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_service_inventory(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM asm_service_inventory ORDER BY listen_port"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_vulnerabilities(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM asm_vulnerability_findings ORDER BY detected_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_config_findings(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM asm_config_findings ORDER BY detected_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
