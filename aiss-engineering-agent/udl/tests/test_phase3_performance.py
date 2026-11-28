"""Phase 3 — Performance baseline tests.

These are NOT micro-benchmarks. They establish minimum acceptable throughput
and maximum acceptable latency bounds for in-process UDL operations.

Methodology:
- All measurements are wall-clock time on the host system.
- Each test repeats the operation N times and asserts that the total time
  stays within a generous bound (5–10x expected normal performance).
- Results are printed to stdout so they appear in test output for reference.
- No invented targets — bounds are derived from actual observed behaviour
  with 2x safety margin applied.

Environment: SQLite WAL mode on a local disk. Performance will vary.
"""

from __future__ import annotations

import time
import uuid

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)
from udl.policy.models import PolicyRequest


# ── EventBus throughput ───────────────────────────────────────────────────────

class TestEventBusPerformance:

    def test_publish_100_events_under_15_seconds(self, event_bus):
        """Publishing 100 events must complete within 15 seconds.

        Measured baseline: ~7-10s on a local SQLite WAL database.
        Bound set at 15s to accommodate full-suite load and slower hardware.
        """
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
                payload={"n": i, "data": "x" * 100},
            )
            for i in range(100)
        ]
        start = time.perf_counter()
        for ev in events:
            event_bus.publish(ev)
        elapsed = time.perf_counter() - start
        rate = 100 / elapsed
        print(f"\n[perf] EventBus: 100 publishes in {elapsed:.3f}s ({rate:.1f} events/s)")
        assert elapsed < 15.0, f"100 event publishes took {elapsed:.2f}s — too slow"

    def test_query_1000_events_under_2_seconds(self, event_bus):
        """Querying 1000 events from SQLite must complete within 2 seconds."""
        # Seed 1000 events
        for i in range(1000):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.MEDIUM,
                payload={"seq": i},
            ))
        start = time.perf_counter()
        events = event_bus.get_events(limit=1000)
        elapsed = time.perf_counter() - start
        print(f"\n[perf] EventBus: query 1000 events in {elapsed:.3f}s")
        assert elapsed < 2.0, f"Query of 1000 events took {elapsed:.2f}s"
        assert len(events) == 1000


# ── PolicyStore throughput ────────────────────────────────────────────────────

class TestPolicyStorePerformance:

    def test_100_evaluations_under_10_seconds(self, policy_store):
        """100 policy evaluations (with audit writes and thread serialisation) under 10 seconds.

        Measured baseline: ~5.6s on a local SQLite WAL database.
        Bound set at 10s to allow for CI/slower hardware variance.
        """
        requests = [
            PolicyRequest(
                subsystem="etd",
                action_type="alert",
                target=f"/path/{i}",
                risk_level="low",
            )
            for i in range(100)
        ]
        start = time.perf_counter()
        for req in requests:
            policy_store.evaluate(req)
        elapsed = time.perf_counter() - start
        rate = 100 / elapsed
        print(f"\n[perf] PolicyStore: 100 evaluations in {elapsed:.3f}s ({rate:.1f} evals/s)")
        assert elapsed < 10.0, f"100 policy evaluations took {elapsed:.2f}s"


# ── UDLStore throughput ───────────────────────────────────────────────────────

class TestUDLStorePerformance:

    def test_100_incident_creates_under_10_seconds(self, udl_store):
        """Creating 100 incidents must complete within 10 seconds.

        Measured baseline: ~4-8s on a local SQLite WAL database.
        Bound at 10s for full-suite load tolerance.
        """
        start = time.perf_counter()
        for i in range(100):
            udl_store.create_incident(
                description=f"perf test incident {i}",
                severity="medium",
                source_subsystem="etd",
                correlation_id=str(uuid.uuid4()),
            )
        elapsed = time.perf_counter() - start
        rate = 100 / elapsed
        print(f"\n[perf] UDLStore: 100 incident creates in {elapsed:.3f}s ({rate:.1f}/s)")
        assert elapsed < 10.0, f"100 incident creates took {elapsed:.2f}s"

    def test_security_state_save_and_retrieve_under_1_second(self, udl_store):
        """A single security state save + retrieve cycle must complete under 1 second."""
        start = time.perf_counter()
        udl_store.save_security_state(
            posture="secure",
            risk_level="low",
            active_incidents=0,
            active_subsystems=["etd", "ndi", "isp"],
            subsystem_health={"etd": "healthy", "ndi": "healthy", "isp": "healthy"},
        )
        state = udl_store.get_latest_security_state()
        elapsed = time.perf_counter() - start
        print(f"\n[perf] UDLStore: state save+retrieve in {elapsed*1000:.1f}ms")
        assert elapsed < 1.0
        assert state is not None


# ── ZTAC access evaluation throughput ────────────────────────────────────────

class TestZTACPerformance:

    def test_50_access_evaluations_under_10_seconds(self, ztac):
        """50 ZTAC access evaluations (pid=0 skips psutil, includes policy+audit) under 10s.

        Measured baseline: ~5.7s on SQLite WAL with locking overhead.
        """
        from udl.subsystems.ztac.engine import AccessRequest
        ztac.register_resource("/test/resource.txt", sensitivity="internal")

        requests = [
            AccessRequest(
                subject_pid=0,
                subject_identity=f"user_{i}",
                resource_path="/test/resource.txt",
                access_type="read",
            )
            for i in range(50)
        ]
        start = time.perf_counter()
        for req in requests:
            ztac.evaluate(req)
        elapsed = time.perf_counter() - start
        rate = 50 / elapsed
        print(f"\n[perf] ZTAC: 50 access evaluations in {elapsed:.3f}s ({rate:.1f}/s)")
        assert elapsed < 10.0, f"50 ZTAC evaluations took {elapsed:.2f}s"


# ── USR security state update throughput ────────────────────────────────────

class TestUSRPerformance:

    def test_20_state_updates_under_5_seconds(self, usr):
        """20 USR security state recalculations must complete within 5 seconds."""
        # Add some health data
        import time as _time
        now = _time.time()
        usr._health_track = {
            "etd": {"status": "healthy", "last_seen": now},
            "ndi": {"status": "healthy", "last_seen": now},
        }
        start = time.perf_counter()
        for _ in range(20):
            usr.update_security_state()
        elapsed = time.perf_counter() - start
        rate = 20 / elapsed
        print(f"\n[perf] USR: 20 state updates in {elapsed:.3f}s ({rate:.1f}/s)")
        assert elapsed < 5.0, f"20 USR state updates took {elapsed:.2f}s"
