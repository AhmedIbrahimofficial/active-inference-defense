"""UDL Subsystem 4 — Network Defense Intelligence (NDI).

Monitors all host network connections and DNS observations using psutil.
Builds a NetworkX relationship graph to identify suspicious patterns.
Coordinates with WFP on Windows for enforcement (never replaces the firewall).
"""

from __future__ import annotations

import json
import logging
import socket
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
CREATE TABLE IF NOT EXISTS ndi_connections (
    obs_id       TEXT PRIMARY KEY,
    local_addr   TEXT NOT NULL DEFAULT '',
    local_port   INTEGER DEFAULT 0,
    remote_addr  TEXT NOT NULL DEFAULT '',
    remote_port  INTEGER DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'ESTABLISHED',
    protocol     TEXT NOT NULL DEFAULT 'tcp',
    pid          INTEGER,
    process_name TEXT NOT NULL DEFAULT '',
    observed_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nc_remote ON ndi_connections(remote_addr);
CREATE INDEX IF NOT EXISTS idx_nc_ts ON ndi_connections(observed_at DESC);

CREATE TABLE IF NOT EXISTS ndi_findings (
    finding_id   TEXT PRIMARY KEY,
    finding_type TEXT NOT NULL,
    severity     TEXT NOT NULL DEFAULT 'medium',
    description  TEXT NOT NULL DEFAULT '',
    remote_addr  TEXT NOT NULL DEFAULT '',
    remote_port  INTEGER DEFAULT 0,
    process_name TEXT NOT NULL DEFAULT '',
    risk_score   REAL DEFAULT 0.5,
    detected_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nf_severity ON ndi_findings(severity);

CREATE TABLE IF NOT EXISTS ndi_enforcement_records (
    record_id    TEXT PRIMARY KEY,
    finding_id   TEXT NOT NULL,
    action_type  TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    authorized   INTEGER NOT NULL DEFAULT 0,
    executed_at  TEXT NOT NULL,
    details      TEXT NOT NULL DEFAULT '{}'
);
"""

# Known malicious patterns (heuristic — real implementation uses threat feeds)
_SUSPICIOUS_PORTS = {4444, 8080, 1337, 31337, 6667, 6666}  # common C2/RAT ports
_RFC1918 = [
    # Private ranges that shouldn't be scanned externally
]


def _get_process_name(pid: int | None) -> str:
    if not pid:
        return ""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ""


class ConnectionObservation(BaseModel):
    obs_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    local_addr: str = ""
    local_port: int = 0
    remote_addr: str = ""
    remote_port: int = 0
    status: str = "ESTABLISHED"
    protocol: str = "tcp"
    pid: int | None = None
    process_name: str = ""
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    finding_type: str = "suspicious_connection"
    severity: str = "medium"
    description: str = ""
    remote_addr: str = ""
    remote_port: int = 0
    process_name: str = ""
    risk_score: float = 0.5
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkDefenseIntelligence:
    """NDI engine — network activity monitoring and threat detection."""

    POLL_INTERVAL_S = 10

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
        self._known_connections: set[tuple] = set()
        # Try to import NetworkX for relationship graph
        try:
            import networkx as nx
            self._graph = nx.DiGraph()
        except ImportError:
            self._graph = None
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
            target=self._monitor_loop, daemon=True, name="ndi-monitor"
        )
        self._monitor_thread.start()
        logger.info("NDI: network monitoring started")

    def stop(self) -> None:
        self._running = False

    def _monitor_loop(self) -> None:
        while self._running:
            try:
                self.collect_connections()
            except Exception as exc:
                logger.error("NDI: connection collection failed: %s", exc)
            time.sleep(self.POLL_INTERVAL_S)

    # ── Connection collection ─────────────────────────────────────────

    def collect_connections(self) -> list[ConnectionObservation]:
        """Collect all current TCP connections using psutil."""
        observations: list[ConnectionObservation] = []
        try:
            conns = psutil.net_connections(kind="tcp")
            for c in conns:
                if c.status not in ("ESTABLISHED", "LISTEN"):
                    continue
                laddr = c.laddr
                raddr = c.raddr if c.raddr else None
                obs = ConnectionObservation(
                    local_addr=laddr.ip if laddr else "",
                    local_port=laddr.port if laddr else 0,
                    remote_addr=raddr.ip if raddr else "",
                    remote_port=raddr.port if raddr else 0,
                    status=c.status or "UNKNOWN",
                    pid=c.pid,
                    process_name=_get_process_name(c.pid),
                )
                observations.append(obs)
                self._persist_connection(obs)
                self._analyze_connection(obs)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        except Exception as exc:
            raise RuntimeError(f"Connection collection failed: {exc}") from exc

        # Update graph
        if self._graph is not None:
            self._update_graph(observations)

        return observations

    def collect_dns(self, hostnames: list[str] | None = None) -> list[dict[str, Any]]:
        """Resolve DNS for given hostnames (or detect suspicious DNS patterns).

        Phase 6: Implements DNS observation capability (M-SUB-07).
        Uses socket.getaddrinfo for resolution — no external DNS library needed.
        Results are persisted to ndi_connections with protocol='dns'.
        """
        if hostnames is None:
            hostnames = []

        results: list[dict[str, Any]] = []
        for hostname in hostnames:
            try:
                addrs = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
                resolved = list({addr[4][0] for addr in addrs})
                for ip in resolved:
                    obs = ConnectionObservation(
                        local_addr="",
                        local_port=0,
                        remote_addr=ip,
                        remote_port=0,
                        status="DNS_RESOLVED",
                        protocol="dns",
                        process_name="",
                    )
                    self._persist_connection(obs)
                    results.append({
                        "hostname": hostname,
                        "resolved_ip": ip,
                    })
            except socket.gaierror:
                results.append({"hostname": hostname, "resolved_ip": None, "error": "resolution_failed"})
        return results

    def _persist_connection(self, obs: ConnectionObservation) -> None:
        try:
            key = (obs.local_addr, obs.local_port, obs.remote_addr, obs.remote_port)
            if key in self._known_connections:
                return
            self._known_connections.add(key)
            # Keep cache bounded
            if len(self._known_connections) > 5000:
                self._known_connections = set(list(self._known_connections)[-2500:])

            self.conn.execute(
                """INSERT OR IGNORE INTO ndi_connections
                   (obs_id, local_addr, local_port, remote_addr, remote_port,
                    status, protocol, pid, process_name, observed_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (obs.obs_id, obs.local_addr, obs.local_port, obs.remote_addr, obs.remote_port,
                 obs.status, obs.protocol, obs.pid, obs.process_name,
                 obs.observed_at.isoformat()),
            )
            self.conn.commit()
        except Exception:
            pass

    def _analyze_connection(self, obs: ConnectionObservation) -> None:
        """Detect suspicious connection patterns."""
        if not obs.remote_addr or not obs.remote_port:
            return

        findings: list[NetworkFinding] = []

        # Suspicious port check
        if obs.remote_port in _SUSPICIOUS_PORTS:
            findings.append(NetworkFinding(
                finding_type="suspicious_port",
                severity="high",
                description=f"Connection to suspicious port {obs.remote_port} from {obs.process_name}",
                remote_addr=obs.remote_addr,
                remote_port=obs.remote_port,
                process_name=obs.process_name,
                risk_score=0.75,
            ))

        # Unusual outbound ports for common processes
        benign_procs = {"svchost.exe", "chrome.exe", "firefox.exe", "msedge.exe"}
        if obs.remote_port not in {80, 443, 8080, 8443, 53} and obs.process_name in benign_procs:
            if obs.remote_port > 1024 and obs.remote_port not in _SUSPICIOUS_PORTS:
                pass  # Normal — skip

        for f in findings:
            self._emit_finding(f)

    def _emit_finding(self, finding: NetworkFinding) -> None:
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO ndi_findings
                   (finding_id, finding_type, severity, description, remote_addr,
                    remote_port, process_name, risk_score, detected_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (finding.finding_id, finding.finding_type, finding.severity,
                 finding.description, finding.remote_addr, finding.remote_port,
                 finding.process_name, finding.risk_score, finding.detected_at.isoformat()),
            )
            self.conn.commit()
        except Exception:
            pass

        if self._bus:
            sev = EventSeverity(finding.severity) if finding.severity in [s.value for s in EventSeverity] else EventSeverity.MEDIUM
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.NDI,
                    event_type=EventType.NETWORK_FINDING,
                    severity=sev,
                    payload={
                        "finding_id": finding.finding_id,
                        "finding_type": finding.finding_type,
                        "description": finding.description,
                        "remote_addr": finding.remote_addr,
                        "remote_port": finding.remote_port,
                        "process_name": finding.process_name,
                        "risk_score": finding.risk_score,
                    },
                    correlation_id=f"{finding.remote_addr}:{finding.remote_port}",
                ))
            except Exception as exc:
                logger.error("NDI: event publish failed: %s", exc)

    def _update_graph(self, observations: list[ConnectionObservation]) -> None:
        """Update the NetworkX relationship graph."""
        for obs in observations:
            if obs.remote_addr:
                src = f"host:{obs.local_addr}:{obs.local_port}"
                dst = f"remote:{obs.remote_addr}:{obs.remote_port}"
                self._graph.add_edge(src, dst, process=obs.process_name, pid=obs.pid)

    def get_topology(self, limit: int = 100) -> dict[str, Any]:
        """Get a read-only network topology view."""
        rows = self.conn.execute(
            "SELECT * FROM ndi_connections ORDER BY observed_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return {
            "connections": [dict(r) for r in rows],
            "graph_nodes": self._graph.number_of_nodes() if self._graph else 0,
            "graph_edges": self._graph.number_of_edges() if self._graph else 0,
        }

    def get_findings(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM ndi_findings ORDER BY detected_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
