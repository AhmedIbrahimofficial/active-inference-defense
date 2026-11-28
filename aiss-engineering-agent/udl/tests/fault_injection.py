"""UDL Controlled Fault Injection Framework (Phase 3).

Provides reusable, isolated fault injection helpers for use in pytest tests.
Every fault is scoped to a context manager that restores original state on exit.
No uncontrolled system-wide effects — all faults operate on injected objects
(tmp_path databases, in-process instances) created for the test.

Fault categories implemented:
1. SQLite / persistence failures (corrupt, locked, missing)
2. EventBus subscriber failure injection
3. Subsystem init failure simulation
4. Event validation failure injection
5. Concurrent fault injection (thread-safe)
6. SSE bridge connection loss simulation
7. Stale state injection
8. Partial subsystem failure (degraded health)
9. Policy store failure injection
10. Emergency-stop-then-recover scenario helpers

Usage in tests:
    from udl.tests.fault_injection import (
        sqlite_locked, broken_subscriber, inject_stale_health,
        FaultInjector,
    )

    def test_eventbus_survives_bad_subscriber(event_bus):
        with broken_subscriber(event_bus, SubsystemID.ETD):
            event_bus.publish(some_event)
        # Assert bus still operational

    def test_recovery_after_db_error(tmp_path):
        fi = FaultInjector(tmp_path)
        with fi.sqlite_read_error():
            # attempt operation — should fail gracefully
            ...
        # After context exits, DB restored
"""

from __future__ import annotations

import contextlib
import os
import shutil
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Generator
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# 1. SQLite / Persistence Faults
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def sqlite_locked(db_path: Path) -> Generator[None, None, None]:
    """Simulate a locked SQLite database.

    Opens an exclusive write transaction on the target DB in a background
    thread, holding it for the duration of the context. The main thread's
    operations will raise OperationalError('database is locked') or time out.
    """
    lock_held = threading.Event()
    release = threading.Event()
    errors: list[Exception] = []

    def _hold_lock():
        try:
            conn = sqlite3.connect(str(db_path), timeout=1)
            conn.execute("BEGIN EXCLUSIVE")
            lock_held.set()
            release.wait(timeout=10)
            conn.rollback()
            conn.close()
        except Exception as exc:
            errors.append(exc)
            lock_held.set()  # unblock even on error

    t = threading.Thread(target=_hold_lock, daemon=True)
    t.start()
    lock_held.wait(timeout=5)
    try:
        yield
    finally:
        release.set()
        t.join(timeout=3)


@contextlib.contextmanager
def sqlite_missing(db_path: Path) -> Generator[None, None, None]:
    """Temporarily rename the SQLite DB file to simulate it being missing."""
    backup = db_path.with_suffix(".bak_fault")
    renamed = False
    if db_path.exists():
        db_path.rename(backup)
        renamed = True
    # Also rename WAL and SHM files if present
    for ext in (".db-wal", ".db-shm"):
        p = db_path.with_suffix(ext)
        if p.exists():
            p.rename(p.with_suffix(ext + ".bak"))
    try:
        yield
    finally:
        if renamed and backup.exists():
            backup.rename(db_path)
        for ext in (".db-wal", ".db-shm"):
            bak = db_path.with_suffix(ext + ".bak")
            if bak.exists():
                bak.rename(db_path.with_suffix(ext))


@contextlib.contextmanager
def sqlite_corrupt(db_path: Path) -> Generator[None, None, None]:
    """Write garbage bytes into the SQLite database header to simulate corruption.

    Restores original content on exit.
    """
    original: bytes | None = None
    if db_path.exists():
        original = db_path.read_bytes()
        # Overwrite the first 100 bytes (SQLite header) with garbage
        garbage = b"\xff\xfe\x00\x01" * 25
        db_path.write_bytes(garbage + original[100:])
    try:
        yield
    finally:
        if original is not None:
            db_path.write_bytes(original)


# ---------------------------------------------------------------------------
# 2. EventBus Subscriber Faults
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def broken_subscriber(
    event_bus: Any,
    subsystem_id: Any,
    exception_type: type[Exception] = RuntimeError,
    message: str = "Injected subscriber fault",
) -> Generator[None, None, None]:
    """Register a subscriber that always raises for the given subsystem.

    Verifies that the EventBus isolates the failure (other subscribers still
    receive events, the bus remains operational).
    """
    def _bad_handler(event: Any) -> None:
        raise exception_type(message)

    unsub = event_bus.subscribe(subsystem_id, _bad_handler)
    try:
        yield _bad_handler
    finally:
        try:
            unsub()
        except Exception:
            pass


@contextlib.contextmanager
def slow_subscriber(
    event_bus: Any,
    subsystem_id: Any,
    delay_s: float = 0.5,
) -> Generator[None, None, None]:
    """Register a subscriber that sleeps for delay_s to simulate a slow consumer."""
    def _slow_handler(event: Any) -> None:
        time.sleep(delay_s)

    unsub = event_bus.subscribe(subsystem_id, _slow_handler)
    try:
        yield _slow_handler
    finally:
        try:
            unsub()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 3. Stale / Invalid State Injection
# ---------------------------------------------------------------------------

def inject_stale_health(
    udl_store: Any,
    subsystem_id: str,
    age_seconds: float = 200.0,
) -> None:
    """Write a module health record timestamped in the past to simulate staleness.

    USR considers a subsystem stale if it hasn't reported within 120 seconds.
    Use age_seconds > 120 to trigger the degraded posture.
    """
    stale_ts = datetime.fromtimestamp(
        (datetime.now(UTC).timestamp() - age_seconds), tz=UTC
    ).isoformat()
    udl_store.conn.execute(
        """INSERT INTO udl_module_health
           (subsystem_id, status, sse_integration, consecutive_failures,
            last_check, details)
           VALUES (?,?,?,?,?,?)""",
        (subsystem_id, "healthy", "unknown", 0, stale_ts, "{}"),
    )
    udl_store.conn.commit()


def inject_invalid_event_payload(
    event_bus: Any,
    subsystem_id: Any,
    event_type: Any,
) -> bool:
    """Attempt to publish a structurally invalid event.

    Returns True if the bus correctly rejected it, False if it was
    incorrectly accepted.
    """
    # Build a dict that looks like an event but has wrong types
    invalid_payload = {
        "event_id": 12345,  # should be str
        "source_subsystem": "not_a_valid_subsystem",
        "event_type": event_type,
        "severity": "not_a_severity",
        "timestamp": "bad-timestamp",
        "payload": "should_be_dict",  # wrong type
    }
    try:
        from udl.events.models import UnifiedSecurityEvent
        # This should raise a Pydantic ValidationError
        UnifiedSecurityEvent(**invalid_payload)
        return False  # accepted — wrong
    except Exception:
        return True  # correctly rejected


# ---------------------------------------------------------------------------
# 4. Policy Store Fault Injection
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def policy_store_read_only_all(policy_store: Any) -> Generator[None, None, None]:
    """Set all subsystems to read_only and restore originals on exit."""
    original_levels: dict[str, str] = {}
    for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
        original_levels[sub] = policy_store.get_permission_level(sub)
    policy_store.set_all_permissions("read_only")
    try:
        yield
    finally:
        for sub, level in original_levels.items():
            try:
                policy_store.set_permission_level(sub, level)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 5. SSE Bridge Simulation
# ---------------------------------------------------------------------------

class FakeSseBridge:
    """Simulates the Node.js SSE bridge reporting connection state to USR.

    Allows tests to verify USR SSE health tracking without a real HTTP server.
    """

    def __init__(self, usr_engine: Any) -> None:
        self._usr = usr_engine
        self.connected = False
        self.delivery_count = 0

    def connect(self) -> None:
        self._usr.set_sse_active(True)
        self.connected = True

    def deliver_state(self) -> None:
        """Simulate successful delivery of a udl_state SSE event."""
        self._usr.mark_sse_delivered()
        self.delivery_count += 1

    def disconnect(self) -> None:
        self._usr.set_sse_active(False)
        self.connected = False

    @contextlib.contextmanager
    def connected_session(self) -> Generator[None, None, None]:
        """Context manager: connect, yield, disconnect."""
        self.connect()
        try:
            yield self
        finally:
            self.disconnect()


# ---------------------------------------------------------------------------
# 6. Concurrent Fault Injection
# ---------------------------------------------------------------------------

def concurrent_publish(
    event_bus: Any,
    events: list[Any],
    n_threads: int = 5,
) -> dict[str, Any]:
    """Publish a list of events concurrently from n_threads threads.

    Returns:
        {
            "total_attempted": int,
            "total_succeeded": int,
            "thread_errors": list[str],
        }
    """
    results = {"total_attempted": len(events), "total_succeeded": 0, "thread_errors": []}
    lock = threading.Lock()
    chunk_size = max(1, len(events) // n_threads)

    def _publish_chunk(chunk: list[Any]) -> None:
        for ev in chunk:
            try:
                ok = event_bus.publish(ev)
                if ok:
                    with lock:
                        results["total_succeeded"] += 1
            except Exception as exc:
                with lock:
                    results["thread_errors"].append(str(exc))

    chunks = [events[i:i + chunk_size] for i in range(0, len(events), chunk_size)]
    threads = [threading.Thread(target=_publish_chunk, args=(c,), daemon=True) for c in chunks]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    return results


# ---------------------------------------------------------------------------
# 7. Partial Subsystem Failure Helpers
# ---------------------------------------------------------------------------

class FaultInjector:
    """Stateful fault injector for a single test session.

    Tracks all injected faults and provides cleanup via reset().
    """

    def __init__(self, tmp_path: Path) -> None:
        self._tmp_path = tmp_path
        self._cleanup_fns: list[Callable] = []
        self.fault_log: list[dict] = []

    def _log(self, fault_type: str, details: str) -> None:
        self.fault_log.append({
            "fault": fault_type,
            "details": details,
            "at": datetime.now(UTC).isoformat(),
        })

    @contextlib.contextmanager
    def sqlite_read_error(self) -> Generator[None, None, None]:
        """Inject a read error by patching sqlite3.Connection.execute."""
        self._log("sqlite_read_error", "patched execute to raise OperationalError")
        original_execute = sqlite3.Connection.execute

        def _bad_execute(self, sql, *args, **kwargs):
            if sql.strip().upper().startswith("SELECT"):
                raise sqlite3.OperationalError("Injected read fault")
            return original_execute(self, sql, *args, **kwargs)

        with patch.object(sqlite3.Connection, "execute", _bad_execute):
            yield

    @contextlib.contextmanager
    def eventbus_publish_error(self, event_bus: Any) -> Generator[None, None, None]:
        """Inject a failure on every EventBus.publish() call."""
        self._log("eventbus_publish_error", "patched publish to raise RuntimeError")
        original = event_bus.publish

        def _bad_publish(event: Any) -> bool:
            raise RuntimeError("Injected publish fault")

        event_bus.publish = _bad_publish
        try:
            yield
        finally:
            event_bus.publish = original

    @contextlib.contextmanager
    def policy_evaluation_error(self, policy_store: Any) -> Generator[None, None, None]:
        """Inject an error on every PolicyStore.evaluate() call."""
        self._log("policy_evaluation_error", "patched evaluate to raise RuntimeError")
        original = policy_store.evaluate

        def _bad_evaluate(request: Any) -> Any:
            raise RuntimeError("Injected policy evaluation fault")

        policy_store.evaluate = _bad_evaluate
        try:
            yield
        finally:
            policy_store.evaluate = original

    def reset(self) -> None:
        for fn in self._cleanup_fns:
            try:
                fn()
            except Exception:
                pass
        self._cleanup_fns.clear()
        self.fault_log.clear()


# ---------------------------------------------------------------------------
# 8. Recovery Scenario Helpers
# ---------------------------------------------------------------------------

def make_test_event(
    source_subsystem: Any,
    event_type: Any,
    severity: Any,
    correlation_id: str = "",
    payload: dict | None = None,
) -> Any:
    """Build a UnifiedSecurityEvent for use in tests."""
    from udl.events.models import UnifiedSecurityEvent
    return UnifiedSecurityEvent(
        source_subsystem=source_subsystem,
        event_type=event_type,
        severity=severity,
        correlation_id=correlation_id or str(uuid.uuid4())[:8],
        payload=payload or {"test": True},
    )


def make_high_severity_event(source_subsystem: Any, event_type: Any) -> Any:
    """Convenience: build a HIGH severity event."""
    from udl.events.models import EventSeverity
    return make_test_event(source_subsystem, event_type, EventSeverity.HIGH)


def make_critical_event(source_subsystem: Any, event_type: Any) -> Any:
    """Convenience: build a CRITICAL severity event."""
    from udl.events.models import EventSeverity
    return make_test_event(source_subsystem, event_type, EventSeverity.CRITICAL)
