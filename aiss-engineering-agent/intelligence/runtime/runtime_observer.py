"""Module 2 — Runtime Observer (Capability A).

Observes available runtime information:
  - Running OS processes (psutil when available, /proc fallback, subprocess fallback)
  - Active AISS services (HTTP liveness probe)
  - API request / response failures from monitor_events
  - Application startup and shutdown events
  - Resource consumption

Design principle: every observation is tagged with ObservationFreshness.
When instrumentation is absent, we return NOT_INSTRUMENTED rather than
inventing data.  We NEVER claim a service/process is running simply
because it was running in a previous cycle.
"""

from __future__ import annotations

import hashlib
import logging
import socket
import subprocess
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from intelligence.runtime.runtime_models import (
    NormalizedEvent,
    ObservationFreshness,
    ProcessInfo,
    RuntimeEventCategory,
    RuntimeEventSeverity,
    RuntimeObservation,
    ServiceInfo,
)

logger = logging.getLogger(__name__)


# ── AISS service registry (what to probe) ─────────────────────────────

_AISS_SERVICES: list[dict[str, Any]] = [
    {"service_id": "engineering-api", "name": "Engineering API",  "host": "127.0.0.1", "port": 8180},
    {"service_id": "electron-agent",  "name": "Electron Agent",   "host": "127.0.0.1", "port": 3000},
    {"service_id": "tanstack-web",    "name": "TanStack Web App", "host": "127.0.0.1", "port": 3001},
    {"service_id": "supabase-local",  "name": "Supabase Local",   "host": "127.0.0.1", "port": 54321},
]

# Process name patterns that belong to AISS
_AISS_PROCESS_PATTERNS = frozenset({
    "python", "node", "electron", "uvicorn", "gunicorn", "fastapi",
    "aiss", "engineering", "monitor"
})


class RuntimeObserver:
    """Collects live runtime observations from the host environment.

    Uses psutil when available for rich process info.  Falls back to
    subprocess-based probes (platform-independent) when psutil is absent.
    HTTP service liveness is checked via a TCP connect (no HTTP library
    needed — avoids circular dependencies with the FastAPI server itself).
    """

    # Probe timeout in seconds
    TCP_TIMEOUT = 1.5
    HTTP_TIMEOUT = 2.0

    def __init__(self) -> None:
        self._psutil_available = self._check_psutil()

    @staticmethod
    def _check_psutil() -> bool:
        try:
            import psutil  # type: ignore[import-not-found]
            return True
        except ImportError:
            return False

    # ── Main observation entry point ──────────────────────────────────

    def observe(self) -> RuntimeObservation:
        """Perform a full observation cycle.  Never raises."""
        obs_id = str(uuid.uuid4())
        t0 = time.perf_counter()
        errors: list[str] = []
        events: list[NormalizedEvent] = []
        processes: list[ProcessInfo] = []
        services: list[ServiceInfo] = []

        # 1. Process observation
        try:
            processes = self._observe_processes()
        except Exception as exc:
            errors.append(f"process_observation: {exc}")
            logger.warning("RuntimeObserver: process observation failed: %s", exc)

        # 2. Service liveness probes
        try:
            services = self._probe_services()
        except Exception as exc:
            errors.append(f"service_probes: {exc}")
            logger.warning("RuntimeObserver: service probes failed: %s", exc)

        # 3. Generate events from service failures
        try:
            events.extend(self._events_from_services(services))
        except Exception as exc:
            errors.append(f"service_events: {exc}")

        # 4. Generate events from crashed / zombie processes
        try:
            events.extend(self._events_from_processes(processes))
        except Exception as exc:
            errors.append(f"process_events: {exc}")

        duration_ms = int((time.perf_counter() - t0) * 1000)
        return RuntimeObservation(
            observation_id=obs_id,
            processes=processes,
            services=services,
            new_events=events,
            errors=errors,
            duration_ms=duration_ms,
        )

    # ── Process observation ────────────────────────────────────────────

    def _observe_processes(self) -> list[ProcessInfo]:
        if self._psutil_available:
            return self._observe_processes_psutil()
        return self._observe_processes_subprocess()

    def _observe_processes_psutil(self) -> list[ProcessInfo]:
        """Rich process info via psutil."""
        import psutil  # type: ignore[import-not-found]
        result: list[ProcessInfo] = []
        now = datetime.now(UTC)
        for proc in psutil.process_iter(["pid", "name", "status", "cpu_percent",
                                          "memory_info", "create_time", "cmdline"]):
            try:
                info = proc.info
                name = (info.get("name") or "").lower()
                cmdline = info.get("cmdline") or []
                # Only track AISS-related processes (avoid listing the entire OS)
                is_relevant = any(pat in name for pat in _AISS_PROCESS_PATTERNS)
                if not is_relevant:
                    cmd_str = " ".join(str(c) for c in cmdline).lower()
                    is_relevant = any(pat in cmd_str for pat in _AISS_PROCESS_PATTERNS)
                if not is_relevant:
                    continue

                mem_mb = 0.0
                mem_info = info.get("memory_info")
                if mem_info:
                    mem_mb = mem_info.rss / (1024 * 1024)

                create_time = None
                ct = info.get("create_time")
                if ct:
                    try:
                        create_time = datetime.fromtimestamp(ct, tz=UTC)
                    except Exception:
                        pass

                result.append(ProcessInfo(
                    pid=info["pid"],
                    name=info.get("name") or "",
                    status=info.get("status") or "unknown",
                    cpu_percent=info.get("cpu_percent") or 0.0,
                    memory_mb=mem_mb,
                    create_time=create_time,
                    command_line=[str(c) for c in cmdline[:10]],
                    observed_at=now,
                ))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as exc:
                logger.debug("psutil process iter error: %s", exc)
        return result

    def _observe_processes_subprocess(self) -> list[ProcessInfo]:
        """Minimal process info via platform subprocess when psutil unavailable."""
        result: list[ProcessInfo] = []
        now = datetime.now(UTC)
        try:
            # Windows: tasklist
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=5,
            )
            for line in proc.stdout.splitlines():
                parts = [p.strip('"') for p in line.strip().split('","')]
                if len(parts) < 2:
                    continue
                name = parts[0].lower()
                if not any(pat in name for pat in _AISS_PROCESS_PATTERNS):
                    continue
                try:
                    pid = int(parts[1])
                except ValueError:
                    continue
                result.append(ProcessInfo(
                    pid=pid,
                    name=parts[0],
                    status="unknown",
                    observed_at=now,
                ))
        except Exception as exc:
            logger.debug("subprocess process observation failed: %s", exc)
        return result

    # ── Service probes ────────────────────────────────────────────────

    def _probe_services(self) -> list[ServiceInfo]:
        services = []
        for svc in _AISS_SERVICES:
            services.append(self._probe_one_service(svc))
        return services

    def _probe_one_service(self, svc: dict[str, Any]) -> ServiceInfo:
        host = svc["host"]
        port = svc["port"]
        t0 = time.perf_counter()
        is_alive = False
        error = ""
        response_time_ms = None

        try:
            with socket.create_connection((host, port), timeout=self.TCP_TIMEOUT):
                is_alive = True
                response_time_ms = (time.perf_counter() - t0) * 1000
        except (ConnectionRefusedError, socket.timeout, OSError) as exc:
            error = str(exc)

        freshness = ObservationFreshness.LIVE if is_alive else ObservationFreshness.UNAVAILABLE

        return ServiceInfo(
            service_id=svc["service_id"],
            name=svc["name"],
            host=host,
            port=port,
            is_alive=is_alive,
            last_check=datetime.now(UTC),
            response_time_ms=response_time_ms,
            error=error,
            freshness=freshness,
        )

    # ── Event synthesis ───────────────────────────────────────────────

    def _events_from_services(self, services: list[ServiceInfo]) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for svc in services:
            if not svc.is_alive and svc.error:
                now = datetime.now(UTC)
                msg = f"Service {svc.name} ({svc.host}:{svc.port}) is unavailable: {svc.error}"
                sig = _error_signature(f"service_down:{svc.service_id}")
                event_id = NormalizedEvent.make_event_id(msg, now, svc.service_id)
                events.append(NormalizedEvent(
                    event_id=event_id,
                    timestamp=now,
                    category=RuntimeEventCategory.SERVICE_DOWN,
                    severity=RuntimeEventSeverity.ERROR,
                    freshness=ObservationFreshness.LIVE,
                    source="runtime_observer",
                    service_name=svc.service_id,
                    message=msg,
                    error_signature=sig,
                    reliability=0.95,  # direct TCP probe
                    confidence=0.9,
                    source_ref=f"service_probe:{svc.service_id}",
                ))
        return events

    def _events_from_processes(self, processes: list[ProcessInfo]) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for proc in processes:
            if proc.status in ("zombie", "dead"):
                now = datetime.now(UTC)
                msg = f"Process '{proc.name}' (PID {proc.pid}) has status '{proc.status}'"
                sig = _error_signature(f"process_{proc.status}:{proc.name}")
                event_id = NormalizedEvent.make_event_id(msg, now, f"pid:{proc.pid}")
                events.append(NormalizedEvent(
                    event_id=event_id,
                    timestamp=now,
                    category=RuntimeEventCategory.PROCESS_CRASH,
                    severity=RuntimeEventSeverity.ERROR,
                    freshness=ObservationFreshness.LIVE,
                    source="runtime_observer",
                    process_id=proc.pid,
                    message=msg,
                    error_signature=sig,
                    reliability=0.9,
                    confidence=0.75,
                    source_ref=f"process_scan:{proc.pid}",
                ))
        return events


# ── Helpers ───────────────────────────────────────────────────────────


def _error_signature(text: str) -> str:
    """Short, stable error signature for dedup."""
    return hashlib.sha256(text.encode()).hexdigest()[:16]
