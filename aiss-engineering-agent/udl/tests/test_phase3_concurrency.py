"""Phase 3 — Concurrency and consistency tests.

Verifies thread-safety of:
- EventBus concurrent publish (already tested in Phase 2 with 50 events;
  Phase 3 extends to 200 events, mixed subsystems, concurrent subscribers)
- PolicyStore concurrent evaluation
- UDLStore concurrent incident creation + state updates
- USR health-track concurrent updates (no race conditions on _health_track dict)
- Idempotency cache under concurrent duplicate injection

All tests use in-process threading only. No external processes.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import Counter

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)
from udl.tests.fault_injection import make_test_event


# ── EventBus concurrency ──────────────────────────────────────────────────────

class TestEventBusConcurrency:

    def test_200_concurrent_publishes_all_persisted(self, event_bus):
        """200 events from 10 threads — all should be persisted in SQLite."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
                payload={"n": i},
            )
            for i in range(200)
        ]
        errors: list[str] = []
        success_count = [0]
        lock = threading.Lock()

        def _publish_chunk(chunk):
            for ev in chunk:
                try:
                    ok = event_bus.publish(ev)
                    if ok:
                        with lock:
                            success_count[0] += 1
                except Exception as exc:
                    with lock:
                        errors.append(str(exc))

        chunk_size = 20
        threads = [
            threading.Thread(target=_publish_chunk, args=(events[i:i+chunk_size],), daemon=True)
            for i in range(0, 200, chunk_size)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)

        assert len(errors) == 0, f"Publish errors: {errors}"
        assert success_count[0] == 200
        total = event_bus.get_event_count()
        assert total >= 200

    def test_concurrent_subscribers_all_receive_events(self, event_bus):
        """Multiple concurrent subscribers to the same subsystem all get events."""
        counters = [Counter() for _ in range(5)]
        locks = [threading.Lock() for _ in range(5)]

        def make_handler(idx):
            def handler(e):
                with locks[idx]:
                    counters[idx]["received"] += 1
            return handler

        for i in range(5):
            event_bus.subscribe(SubsystemID.NDI, make_handler(i))

        # Publish 20 NDI events
        for _ in range(20):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.MEDIUM,
                payload={},
            ))

        # Each subscriber should have received 20 events
        for i, counter in enumerate(counters):
            assert counter["received"] == 20, (
                f"Subscriber {i} received {counter['received']}, expected 20"
            )

    def test_concurrent_duplicate_injection_no_double_delivery(self, event_bus):
        """Concurrent duplicate publishes of the same event_id must result in single delivery."""
        received_ids: list[str] = []
        lock = threading.Lock()

        def _handler(e):
            with lock:
                received_ids.append(e.event_id)

        event_bus.subscribe(SubsystemID.ZTAC, _handler)

        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC,
            event_type=EventType.ACCESS_DENIED,
            severity=EventSeverity.HIGH,
            payload={"dup_test": True},
        )

        # Publish the same event 10 times from 5 threads concurrently
        threads = [
            threading.Thread(target=event_bus.publish, args=(event,), daemon=True)
            for _ in range(10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        # Should have been delivered exactly once
        delivered = received_ids.count(event.event_id)
        assert delivered == 1, f"Expected 1 delivery for duplicate event, got {delivered}"

    def test_concurrent_subscribe_unsubscribe_no_crash(self, event_bus):
        """Concurrent subscribe/unsubscribe operations must not crash the bus."""
        unsub_fns = []
        errors: list[str] = []
        lock = threading.Lock()

        def _subscribe_loop():
            for _ in range(10):
                unsub = event_bus.subscribe(SubsystemID.ETD, lambda e: None)
                with lock:
                    unsub_fns.append(unsub)
                time.sleep(0.001)

        def _unsubscribe_loop():
            for _ in range(5):
                time.sleep(0.002)
                with lock:
                    if unsub_fns:
                        fn = unsub_fns.pop()
                try:
                    fn()
                except Exception as exc:
                    with lock:
                        errors.append(str(exc))

        def _publish_loop():
            for _ in range(10):
                event_bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.SENSOR_HEALTH,
                    severity=EventSeverity.INFO,
                    payload={},
                ))
                time.sleep(0.001)

        threads = [
            threading.Thread(target=_subscribe_loop, daemon=True),
            threading.Thread(target=_unsubscribe_loop, daemon=True),
            threading.Thread(target=_publish_loop, daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0, f"Subscribe/unsubscribe errors: {errors}"


# ── PolicyStore concurrency ───────────────────────────────────────────────────

class TestPolicyStoreConcurrency:

    def test_concurrent_evaluations_no_errors(self, policy_store):
        """50 concurrent policy evaluations must all succeed."""
        from udl.policy.models import PolicyRequest
        errors: list[str] = []
        results: list[str] = []
        lock = threading.Lock()

        def _evaluate():
            try:
                req = PolicyRequest(
                    subsystem="etd",
                    action_type="alert",
                    target="test",
                    risk_level="low",
                )
                decision = policy_store.evaluate(req)
                with lock:
                    results.append(decision.decision.value)
            except Exception as exc:
                with lock:
                    errors.append(str(exc))

        threads = [threading.Thread(target=_evaluate, daemon=True) for _ in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert len(errors) == 0, f"Policy eval errors: {errors}"
        assert len(results) == 50

    def test_concurrent_audit_writes_all_persisted(self, policy_store):
        """50 concurrent evaluations should produce 50 audit records."""
        from udl.policy.models import PolicyRequest
        initial_count_rows = policy_store.conn.execute(
            "SELECT COUNT(*) as c FROM udl_policy_audit"
        ).fetchone()
        initial = initial_count_rows["c"] if initial_count_rows else 0

        threads = []
        for _ in range(50):
            req = PolicyRequest(
                subsystem="ndi",
                action_type="block_connection",
                target="10.0.0.1",
                risk_level="medium",
            )
            threads.append(threading.Thread(
                target=policy_store.evaluate, args=(req,), daemon=True
            ))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        final_rows = policy_store.conn.execute(
            "SELECT COUNT(*) as c FROM udl_policy_audit"
        ).fetchone()
        final = final_rows["c"] if final_rows else 0
        assert final - initial == 50


# ── UDLStore concurrency ──────────────────────────────────────────────────────

class TestUDLStoreConcurrency:

    def test_concurrent_incident_creation_no_duplicates(self, udl_store):
        """20 threads each creating an incident — all 20 should persist."""
        errors: list[str] = []
        ids: list[str] = []
        lock = threading.Lock()

        def _create():
            try:
                inc_id = udl_store.create_incident(
                    description="concurrent test",
                    severity="medium",
                    source_subsystem="etd",
                    correlation_id=str(uuid.uuid4()),
                )
                with lock:
                    ids.append(inc_id)
            except Exception as exc:
                with lock:
                    errors.append(str(exc))

        threads = [threading.Thread(target=_create, daemon=True) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0, f"Incident creation errors: {errors}"
        assert len(ids) == 20
        # All IDs are unique
        assert len(set(ids)) == 20

    def test_concurrent_security_state_saves(self, udl_store):
        """10 concurrent security state saves — all should succeed."""
        errors: list[str] = []

        def _save():
            try:
                udl_store.save_security_state(
                    posture="secure",
                    risk_level="low",
                    active_incidents=0,
                    active_subsystems=["etd"],
                    subsystem_health={"etd": "healthy"},
                    sse_published=False,
                )
            except Exception as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=_save, daemon=True) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0, f"State save errors: {errors}"
        # At least 10 state rows
        rows = udl_store.conn.execute(
            "SELECT COUNT(*) as c FROM udl_security_state"
        ).fetchone()
        assert rows["c"] >= 10


# ── USR concurrent health updates ────────────────────────────────────────────

class TestUSRConcurrentHealthUpdates:

    def test_concurrent_event_handling_no_crash(self, usr, event_bus):
        """USR must handle events arriving from multiple threads simultaneously."""
        usr.start()
        errors: list[str] = []
        lock = threading.Lock()

        def _publish_events(subsystem, n):
            for _ in range(n):
                try:
                    event_bus.publish(UnifiedSecurityEvent(
                        source_subsystem=subsystem,
                        event_type=EventType.BEHAVIOR_FINDING,
                        severity=EventSeverity.HIGH,
                        payload={"description": "concurrent test finding"},
                        correlation_id=str(uuid.uuid4())[:8],
                    ))
                except Exception as exc:
                    with lock:
                        errors.append(str(exc))

        threads = [
            threading.Thread(
                target=_publish_events,
                args=(sub, 5),
                daemon=True,
            )
            for sub in [SubsystemID.ETD, SubsystemID.NDI, SubsystemID.ISP, SubsystemID.DPPG]
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0, f"USR concurrent event errors: {errors}"
        usr.stop()

    def test_update_security_state_thread_safe(self, usr, udl_store):
        """Calling update_security_state() from multiple threads must not corrupt state."""
        errors: list[str] = []

        def _update():
            try:
                usr.update_security_state()
            except Exception as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=_update, daemon=True) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(errors) == 0, f"update_security_state errors: {errors}"
        # Latest state should be retrievable
        state = udl_store.get_latest_security_state()
        assert state is not None
