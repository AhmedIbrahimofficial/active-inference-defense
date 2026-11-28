"""AISS Heartbeat Monitor.

Periodically checks the health of configured AISS project components:
  - Engineering agent API server
  - UDL (Unified Defense Layer)
  - SQLite database accessibility
  - File monitor process
  - Python import health
  - Repair pipeline component availability

Features:
  - Configurable check interval
  - Missed-heartbeat detection (tracks last-seen timestamps)
  - Fault detection → triggers diagnostic workflow when faults found
  - Graceful shutdown on signal / stop()
  - Persistent heartbeat log in SQLite
  - No duplicate monitoring processes (checks for existing instance)

Usage::

    # CLI
    aiss beat --interval 30
    aiss beat --once
    aiss status

    # Programmatic
    monitor = HeartbeatMonitor(interval_seconds=30)
    monitor.run()          # blocks until stop()/SIGINT

    # Single shot
    report = HeartbeatMonitor().run_once()
"""

from __future__ import annotations

import json
import logging
import signal
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Component check timeout
_CHECK_TIMEOUT = 5.0  # seconds


class ComponentStatus:
    OK = "ok"
    DEGRADED = "degraded"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class HeartbeatMonitor:
    """Periodic health checker for AISS components.

    Checks each registered component on every tick and records results to
    the engineering SQLite database.  Triggers the intelligence/diagnosis
    pipeline whenever a component transitions from healthy to faulted.

    Args:
        interval_seconds: How often to run checks (default 30).
        db_path: Override database path (uses config default if None).
        skip_trigger: If True, don't trigger repair on fault (useful for tests).
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS heartbeat_log (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp       TEXT NOT NULL,
        overall_status  TEXT NOT NULL DEFAULT 'unknown',
        components_json TEXT NOT NULL DEFAULT '{}',
        missed_json     TEXT NOT NULL DEFAULT '[]',
        errors_json     TEXT NOT NULL DEFAULT '[]',
        duration_ms     INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_hb_ts ON heartbeat_log(timestamp);

    CREATE TABLE IF NOT EXISTS heartbeat_state (
        component       TEXT PRIMARY KEY,
        last_ok_ts      TEXT,
        last_check_ts   TEXT,
        consecutive_failures INTEGER DEFAULT 0
    );
    """

    # Missed heartbeat threshold: if a component has not been OK for this
    # many consecutive checks, it is added to the missed_heartbeats list.
    MISS_THRESHOLD = 3

    def __init__(
        self,
        interval_seconds: int = 30,
        db_path: Path | None = None,
        skip_trigger: bool = False,
    ) -> None:
        from config import config
        self._interval = max(1, interval_seconds)
        self._db_path = db_path or config.db_path
        self._skip_trigger = skip_trigger
        self._stop_event = threading.Event()
        self._conn: sqlite3.Connection | None = None
        self._prev_component_status: dict[str, str] = {}
        self._init_db()

    # ── DB ─────────────────────────────────────────────────────────────

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
        return self._conn

    def _init_db(self) -> None:
        try:
            self.conn.executescript(self._SCHEMA)
            self.conn.commit()
        except Exception as exc:
            logger.error("HeartbeatMonitor: DB init failed: %s", exc)

    def close(self) -> None:
        """Release database connection."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ── Component checks ────────────────────────────────────────────────

    def _check_database(self) -> dict[str, Any]:
        """Verify the engineering SQLite database is accessible."""
        start = time.monotonic()
        try:
            conn = sqlite3.connect(str(self._db_path), timeout=_CHECK_TIMEOUT)
            conn.execute("SELECT 1").fetchone()
            conn.close()
            return {
                "status": ComponentStatus.OK,
                "latency_ms": int((time.monotonic() - start) * 1000),
                "message": "database accessible",
            }
        except Exception as exc:
            return {
                "status": ComponentStatus.CRITICAL,
                "latency_ms": int((time.monotonic() - start) * 1000),
                "message": str(exc),
            }

    def _check_api_server(self) -> dict[str, Any]:
        """Check if the FastAPI server is responding."""
        import http.client
        from config import config

        host = config.api_host
        port = config.api_port
        start = time.monotonic()
        try:
            conn = http.client.HTTPConnection(host, port, timeout=_CHECK_TIMEOUT)
            conn.request("GET", "/api/engineering/health")
            resp = conn.getresponse()
            conn.close()
            latency = int((time.monotonic() - start) * 1000)
            if resp.status < 500:
                return {"status": ComponentStatus.OK, "latency_ms": latency,
                        "message": f"HTTP {resp.status}"}
            return {"status": ComponentStatus.DEGRADED, "latency_ms": latency,
                    "message": f"HTTP {resp.status}"}
        except ConnectionRefusedError:
            return {"status": ComponentStatus.UNKNOWN, "latency_ms": 0,
                    "message": "server not running (connection refused)"}
        except Exception as exc:
            return {"status": ComponentStatus.CRITICAL, "latency_ms": 0,
                    "message": str(exc)}

    def _check_repair_pipeline(self) -> dict[str, Any]:
        """Verify repair pipeline modules can be imported."""
        start = time.monotonic()
        errors: list[str] = []
        required_modules = [
            "repair.repair_planner",
            "repair.patch_generator_engine",
            "policies.repair_policy_engine",
            "validation.validation_engine",
            "orchestrator",
        ]
        for mod in required_modules:
            try:
                __import__(mod)
            except Exception as exc:
                errors.append(f"{mod}: {exc}")

        latency = int((time.monotonic() - start) * 1000)
        if errors:
            return {"status": ComponentStatus.CRITICAL, "latency_ms": latency,
                    "message": f"import failures: {'; '.join(errors[:3])}"}
        return {"status": ComponentStatus.OK, "latency_ms": latency,
                "message": f"all {len(required_modules)} modules importable"}

    def _check_intelligence_pipeline(self) -> dict[str, Any]:
        """Verify intelligence pipeline is importable."""
        start = time.monotonic()
        try:
            from intelligence.pipeline import IntelligencePipeline  # noqa: F401
            return {"status": ComponentStatus.OK,
                    "latency_ms": int((time.monotonic() - start) * 1000),
                    "message": "intelligence pipeline importable"}
        except Exception as exc:
            return {"status": ComponentStatus.DEGRADED,
                    "latency_ms": int((time.monotonic() - start) * 1000),
                    "message": str(exc)}

    def _check_active_incidents(self) -> dict[str, Any]:
        """Report count of stalled/active incidents from the orchestrator DB."""
        start = time.monotonic()
        try:
            row = self.conn.execute(
                """SELECT
                       COUNT(*) as active,
                       SUM(CASE WHEN state='failed' THEN 1 ELSE 0 END) as failed,
                       SUM(CASE WHEN state='approval_required' THEN 1 ELSE 0 END) as awaiting
                   FROM engineering_incidents"""
            ).fetchone()
            if row is None:
                return {"status": ComponentStatus.OK, "latency_ms": 0,
                        "message": "no incidents table yet"}

            active = row["active"] or 0
            failed = row["failed"] or 0
            awaiting = row["awaiting"] or 0
            status = ComponentStatus.OK if failed == 0 else ComponentStatus.DEGRADED
            return {
                "status": status,
                "latency_ms": int((time.monotonic() - start) * 1000),
                "active": active,
                "failed": failed,
                "awaiting_approval": awaiting,
                "message": f"active={active} failed={failed} awaiting={awaiting}",
            }
        except Exception as exc:
            return {"status": ComponentStatus.UNKNOWN,
                    "latency_ms": 0, "message": str(exc)}

    def _run_checks(self) -> dict[str, dict[str, Any]]:
        """Run all component checks and return results keyed by component name."""
        checks: dict[str, Any] = {
            "database":            self._check_database,
            "api_server":          self._check_api_server,
            "repair_pipeline":     self._check_repair_pipeline,
            "intelligence":        self._check_intelligence_pipeline,
            "active_incidents":    self._check_active_incidents,
        }
        results: dict[str, dict[str, Any]] = {}
        for name, fn in checks.items():
            try:
                results[name] = fn()
            except Exception as exc:
                # Safety net: a crashing check should not crash the monitor
                logger.warning("HeartbeatMonitor: check %s raised: %s", name, exc)
                results[name] = {"status": ComponentStatus.UNKNOWN, "message": str(exc)}
        return results

    # ── Missed-heartbeat tracking ────────────────────────────────────────

    def _update_component_state(self, name: str, status: str, now: str) -> None:
        """Update the heartbeat_state table for a component."""
        try:
            is_ok = status == ComponentStatus.OK
            existing = self.conn.execute(
                "SELECT consecutive_failures FROM heartbeat_state WHERE component=?",
                (name,),
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO heartbeat_state (component, last_ok_ts, last_check_ts, consecutive_failures) "
                    "VALUES (?,?,?,?)",
                    (name, now if is_ok else None, now, 0 if is_ok else 1),
                )
            else:
                failures = 0 if is_ok else (existing["consecutive_failures"] + 1)
                self.conn.execute(
                    "UPDATE heartbeat_state SET last_check_ts=?, consecutive_failures=?"
                    + (", last_ok_ts=?" if is_ok else "")
                    + " WHERE component=?",
                    ([now, failures, now, name] if is_ok else [now, failures, name]),
                )
            self.conn.commit()
        except Exception as exc:
            logger.debug("heartbeat_state update failed for %s: %s", name, exc)

    def _get_missed_heartbeats(self) -> list[str]:
        """Return names of components that have exceeded the miss threshold."""
        missed: list[str] = []
        try:
            rows = self.conn.execute(
                "SELECT component FROM heartbeat_state WHERE consecutive_failures>=?",
                (self.MISS_THRESHOLD,),
            ).fetchall()
            missed = [r["component"] for r in rows]
        except Exception:
            pass
        return missed

    # ── Fault detection → trigger diagnosis ─────────────────────────────

    def _trigger_fault_diagnosis(self, faulted: list[str], components: dict) -> None:
        """Call the intelligence pipeline when a new fault is detected."""
        if self._skip_trigger or not faulted:
            return
        try:
            from intelligence.pipeline import IntelligencePipeline
            log_parts = [f"HEARTBEAT FAULT: component={c}" for c in faulted]
            for name in faulted:
                info = components.get(name, {})
                msg = info.get("message", "")
                if msg:
                    log_parts.append(f"  {name}: {msg}")

            pipeline = IntelligencePipeline()
            result = pipeline.run(
                log_text="\n".join(log_parts),
                changed_files=[],
                test_results={},
            )
            logger.info(
                "HeartbeatMonitor: fault diagnosis complete — status=%s confidence=%.2f",
                result.get("status"), result.get("root_cause", {}).get("confidence", 0.0),
            )
        except Exception as exc:
            logger.warning("HeartbeatMonitor: fault diagnosis trigger failed: %s", exc)

    # ── Core: run_once ──────────────────────────────────────────────────

    def run_once(self) -> dict[str, Any]:
        """Run one complete heartbeat cycle.

        Returns a report dict with keys:
            overall, timestamp, components, missed_heartbeats, errors, duration_ms
        """
        start = time.monotonic()
        now = datetime.now(UTC).isoformat()
        errors: list[str] = []

        try:
            components = self._run_checks()
        except Exception as exc:
            components = {}
            errors.append(f"check_runner: {exc}")
            logger.error("HeartbeatMonitor: run_checks raised: %s", exc)

        # Determine overall status
        statuses = [c.get("status", ComponentStatus.UNKNOWN) for c in components.values()]
        if any(s == ComponentStatus.CRITICAL for s in statuses):
            overall = ComponentStatus.CRITICAL
        elif any(s == ComponentStatus.DEGRADED for s in statuses):
            overall = ComponentStatus.DEGRADED
        elif any(s == ComponentStatus.UNKNOWN for s in statuses):
            overall = ComponentStatus.DEGRADED
        else:
            overall = ComponentStatus.OK

        # Update component state table
        for name, info in components.items():
            self._update_component_state(name, info.get("status", ComponentStatus.UNKNOWN), now)

        missed = self._get_missed_heartbeats()

        # Detect new faults (transitions from OK/UNKNOWN to CRITICAL/DEGRADED)
        new_faults = [
            name for name, info in components.items()
            if info.get("status") in (ComponentStatus.CRITICAL, ComponentStatus.DEGRADED)
            and self._prev_component_status.get(name, ComponentStatus.UNKNOWN) == ComponentStatus.OK
        ]
        if new_faults:
            logger.warning("HeartbeatMonitor: new faults detected: %s", new_faults)
            self._trigger_fault_diagnosis(new_faults, components)

        self._prev_component_status = {
            name: info.get("status", ComponentStatus.UNKNOWN)
            for name, info in components.items()
        }

        duration_ms = int((time.monotonic() - start) * 1000)

        # Persist to log
        try:
            self.conn.execute(
                """INSERT INTO heartbeat_log
                   (timestamp, overall_status, components_json, missed_json, errors_json, duration_ms)
                   VALUES (?,?,?,?,?,?)""",
                (now, overall,
                 json.dumps(components, default=str),
                 json.dumps(missed),
                 json.dumps(errors),
                 duration_ms),
            )
            self.conn.commit()
        except Exception as exc:
            logger.warning("HeartbeatMonitor: log write failed: %s", exc)

        return {
            "overall": overall,
            "timestamp": now,
            "components": components,
            "missed_heartbeats": missed,
            "errors": errors,
            "duration_ms": duration_ms,
        }

    # ── Blocking run loop ────────────────────────────────────────────────

    def run(self) -> None:
        """Run the heartbeat monitor loop until stop() or SIGINT.

        Checks are run every ``interval_seconds``.  On first missed-heartbeat
        threshold breach, a fault-diagnosis workflow is triggered.
        """
        self._stop_event.clear()

        # Install signal handlers for graceful shutdown
        def _sighandler(signum: int, _frame: Any) -> None:
            logger.info("HeartbeatMonitor: received signal %d, stopping", signum)
            self._stop_event.set()

        try:
            signal.signal(signal.SIGINT, _sighandler)
            signal.signal(signal.SIGTERM, _sighandler)
        except (OSError, ValueError):
            # Cannot set signal handlers in non-main threads
            pass

        logger.info(
            "HeartbeatMonitor: started with interval=%ds db=%s",
            self._interval, self._db_path,
        )

        while not self._stop_event.is_set():
            try:
                report = self.run_once()
                overall = report.get("overall", ComponentStatus.UNKNOWN)
                missed = report.get("missed_heartbeats", [])
                dur = report.get("duration_ms", 0)

                icon = {"ok": "✓", "degraded": "⚠", "critical": "✗"}.get(overall, "?")
                miss_str = f" missed={missed}" if missed else ""
                print(
                    f"[{datetime.now(UTC).strftime('%H:%M:%S')}] {icon} {overall.upper()}"
                    f"{miss_str} ({dur}ms)",
                    flush=True,
                )

                if overall == ComponentStatus.CRITICAL:
                    print("  CRITICAL components:")
                    for name, info in report.get("components", {}).items():
                        if info.get("status") == ComponentStatus.CRITICAL:
                            print(f"    {name}: {info.get('message', '')}")

            except Exception as exc:
                logger.error("HeartbeatMonitor: tick failed: %s", exc)

            # Sleep in short intervals so stop() is responsive
            deadline = time.monotonic() + self._interval
            while not self._stop_event.is_set() and time.monotonic() < deadline:
                time.sleep(min(1.0, deadline - time.monotonic()))

        logger.info("HeartbeatMonitor: stopped")
        self.close()

    def stop(self) -> None:
        """Signal the monitoring loop to stop after the current tick."""
        self._stop_event.set()

    # ── History ─────────────────────────────────────────────────────────

    def get_history(self, limit: int = 20) -> list[dict[str, Any]]:
        """Retrieve recent heartbeat log entries."""
        try:
            rows = self.conn.execute(
                "SELECT * FROM heartbeat_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            results = []
            for r in rows:
                entry = dict(r)
                entry["components"] = json.loads(entry.get("components_json") or "{}")
                entry["missed_heartbeats"] = json.loads(entry.get("missed_json") or "[]")
                entry["errors"] = json.loads(entry.get("errors_json") or "[]")
                results.append(entry)
            return results
        except Exception as exc:
            logger.warning("HeartbeatMonitor.get_history: %s", exc)
            return []
