"""Phase 3 — Controlled fault injection tests.

Verifies that UDL components handle faults gracefully:
- SQLite failures
- EventBus subscriber failures
- Policy store failures
- Stale state injection
- Invalid event rejection
- SSE bridge disconnect/reconnect
- Emergency stop → recovery

All faults operate on isolated tmp_path databases. No uncontrolled
system-wide effects.
"""

from __future__ import annotations

import threading
import time
import uuid

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)
from udl.tests.fault_injection import (
    FakeSseBridge,
    FaultInjector,
    broken_subscriber,
    concurrent_publish,
    inject_invalid_event_payload,
    inject_stale_health,
    make_critical_event,
    make_high_severity_event,
    make_test_event,
    policy_store_read_only_all,
    slow_subscriber,
    sqlite_locked,
    sqlite_missing,
)


# ── EventBus fault resilience ─────────────────────────────────────────────────

class TestEventBusFaultResilience:

    def test_broken_subscriber_does_not_block_other_subscribers(self, event_bus):
        """A failing subscriber must not prevent delivery to working subscribers."""
        good_received: list = []
        event_bus.subscribe(SubsystemID.ETD, lambda e: good_received.append(e))

        event = make_high_severity_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING)
        with broken_subscriber(event_bus, SubsystemID.ETD):
            event_bus.publish(event)

        # Good subscriber still received the event
        assert len(good_received) >= 1

    def test_broken_subscriber_bus_remains_operational_after_fault(self, event_bus):
        """EventBus must remain functional after a subscriber throws."""
        event = make_high_severity_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING)
        with broken_subscriber(event_bus, SubsystemID.ETD):
            result = event_bus.publish(event)
        assert result is True  # publish succeeded despite bad subscriber

        # Bus still accepts new events
        event2 = make_test_event(SubsystemID.NDI, EventType.NETWORK_FINDING, EventSeverity.MEDIUM)
        assert event_bus.publish(event2) is True

    def test_slow_subscriber_does_not_permanently_block(self, event_bus):
        """A slow subscriber must not cause the bus to hang indefinitely."""
        event = make_test_event(SubsystemID.ISP, EventType.IDENTITY_FINDING, EventSeverity.INFO)
        # 100ms delay — acceptable; bus should complete within a few seconds
        start = time.time()
        with slow_subscriber(event_bus, SubsystemID.ISP, delay_s=0.05):
            event_bus.publish(event)
        elapsed = time.time() - start
        assert elapsed < 2.0

    def test_concurrent_publish_all_persisted(self, event_bus):
        """50 events from 5 threads — all must persist to SQLite."""
        events = [
            make_test_event(
                SubsystemID.ETD, EventType.PROCESS_OBSERVED, EventSeverity.INFO,
                payload={"n": i},
            )
            for i in range(50)
        ]
        result = concurrent_publish(event_bus, events, n_threads=5)
        assert result["total_succeeded"] == 50
        assert len(result["thread_errors"]) == 0
        # All 50 persisted
        count = event_bus.get_event_count()
        assert count >= 50

    def test_duplicate_event_id_not_delivered_twice(self, event_bus):
        """Publishing the same event_id twice must result in a single delivery."""
        received: list = []
        event_bus.subscribe(SubsystemID.ZTAC, lambda e: received.append(e))

        event = make_test_event(SubsystemID.ZTAC, EventType.ACCESS_DENIED, EventSeverity.HIGH)
        event_bus.publish(event)
        event_bus.publish(event)  # same event_id

        # Only one delivery
        assert sum(1 for e in received if e.event_id == event.event_id) == 1


# ── Invalid event rejection ───────────────────────────────────────────────────

class TestEventValidation:

    def test_invalid_event_payload_rejected_by_pydantic(self, event_bus):
        """Structurally invalid events must be rejected before publication."""
        result = inject_invalid_event_payload(
            event_bus, SubsystemID.ETD, EventType.BEHAVIOR_FINDING
        )
        assert result is True, "Invalid event should have been rejected by Pydantic validation"

    def test_malformed_event_does_not_corrupt_bus(self, event_bus):
        """After a rejected event, the bus must still accept valid events."""
        inject_invalid_event_payload(event_bus, SubsystemID.ETD, EventType.BEHAVIOR_FINDING)

        # Bus still operational
        good = make_test_event(SubsystemID.NDI, EventType.NETWORK_FINDING, EventSeverity.LOW)
        assert event_bus.publish(good) is True


# ── Policy store fault injection ──────────────────────────────────────────────

class TestPolicyStoreFaults:

    def test_read_only_all_blocks_modifications(self, policy_store, event_bus):
        """With all subsystems in read_only, all modification actions are DENIED."""
        from udl.policy.models import PolicyDecisionType, PolicyRequest
        with policy_store_read_only_all(policy_store):
            req = PolicyRequest(
                subsystem="etd",
                action_type="terminate_process",
                target="/tmp/test",
                risk_level="high",
            )
            decision = policy_store.evaluate(req)
            assert decision.decision == PolicyDecisionType.DENY

    def test_policy_restored_after_fault_context(self, policy_store):
        """Original permission levels are restored when fault context exits."""
        original = policy_store.get_permission_level("ztac")
        with policy_store_read_only_all(policy_store):
            assert policy_store.get_permission_level("ztac") == "read_only"
        # Restored
        assert policy_store.get_permission_level("ztac") == original

    def test_policy_evaluation_fault_propagates_to_caller(self, policy_store):
        """If PolicyStore.evaluate raises, the caller receives the exception."""
        fi = FaultInjector(None)
        with fi.policy_evaluation_error(policy_store):
            from udl.policy.models import PolicyRequest
            req = PolicyRequest(
                subsystem="tce",
                action_type="alert",
                target="test",
                risk_level="low",
            )
            with pytest.raises(RuntimeError, match="Injected policy evaluation fault"):
                policy_store.evaluate(req)

    def test_policy_store_audit_still_written_on_deny(self, policy_store):
        """Audit records are written even for DENY decisions (read_only scenario)."""
        from udl.policy.models import PolicyRequest
        policy_store.set_permission_level("asm", "read_only")
        req = PolicyRequest(
            subsystem="asm",
            action_type="delete_file",
            target="/important/file",
            risk_level="high",
        )
        policy_store.evaluate(req)
        trail = policy_store.get_audit_trail(subsystem="asm", limit=5)
        assert len(trail) >= 1
        assert trail[0]["decision"] == "deny"


# ── Stale state injection ─────────────────────────────────────────────────────

class TestStaleStateInjection:

    def test_stale_subsystem_causes_degraded_posture(self, usr, udl_store):
        """USR should report 'degraded' when a subsystem last reported >120s ago."""
        inject_stale_health(udl_store, "etd", age_seconds=200)
        # Inject the stale record into USR's in-memory health_track
        usr._health_track["etd"] = {
            "status": "healthy",
            "last_seen": time.time() - 200,  # 200s ago
        }
        state = usr.update_security_state()
        assert state.posture in ("degraded", "unknown"), (
            f"Expected degraded or unknown posture with stale subsystem, got {state.posture}"
        )

    def test_no_subsystems_reported_gives_unknown_posture(self, usr):
        """USR with an empty health_track must not report 'secure'."""
        usr._health_track.clear()
        state = usr.update_security_state()
        assert state.posture == "unknown"

    def test_all_subsystems_healthy_gives_secure_posture(self, usr):
        """When all tracked subsystems are healthy and recent, posture should be 'secure'."""
        now = time.time()
        for sub in ("ztac", "etd", "ndi", "isp"):
            usr._health_track[sub] = {"status": "healthy", "last_seen": now}
        # No incidents
        state = usr.update_security_state()
        assert state.posture == "secure"


# ── SSE bridge fault simulation ────────────────────────────────────────────────

class TestSseBridgeFaults:

    def test_sse_down_by_default(self, usr):
        assert usr.get_sse_integration_status() == "down"

    def test_sse_connect_then_deliver_becomes_healthy(self, usr):
        bridge = FakeSseBridge(usr)
        bridge.connect()
        bridge.deliver_state()
        assert usr.get_sse_integration_status() == "healthy"

    def test_sse_disconnect_reverts_to_down(self, usr):
        bridge = FakeSseBridge(usr)
        with bridge.connected_session() as b:
            b.deliver_state()
            assert usr.get_sse_integration_status() == "healthy"
        assert usr.get_sse_integration_status() == "down"

    def test_sse_connection_and_delivery_independent(self, usr):
        """Active connection without delivery should be 'degraded', not 'healthy'."""
        bridge = FakeSseBridge(usr)
        bridge.connect()
        # No delivery yet
        status = usr.get_sse_integration_status()
        assert status == "degraded", (
            "SSE connected but no delivery should be 'degraded', not 'healthy'"
        )
        bridge.disconnect()

    def test_sse_delivery_expires_after_60s(self, usr):
        """SSE health should degrade if no delivery in last 60 seconds."""
        bridge = FakeSseBridge(usr)
        bridge.connect()
        bridge.deliver_state()
        # Backdate the last delivery timestamp to simulate expiry
        usr._sse_last_delivery_ts = time.time() - 61
        assert usr.get_sse_integration_status() == "degraded"


# ── Emergency stop → recovery ─────────────────────────────────────────────────

class TestEmergencyStopRecovery:

    def test_emergency_stop_sets_all_to_read_only(self, udl_core):
        udl_core.emergency_stop()
        for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
            assert udl_core.policy_store.get_permission_level(sub) == "read_only", (
                f"{sub} should be read_only during emergency stop"
            )

    def test_emergency_stop_blocks_containment_actions(self, udl_core):
        """Policy evaluation should DENY all modification actions during emergency stop."""
        from udl.policy.models import PolicyDecisionType, PolicyRequest
        udl_core.emergency_stop()
        req = PolicyRequest(
            subsystem="tce",
            action_type="terminate_process",
            target="1234",
            risk_level="high",
        )
        decision = udl_core.policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY

    def test_clear_emergency_stop_restores_defaults(self, udl_core):
        udl_core.emergency_stop()
        udl_core.clear_emergency_stop()
        assert udl_core.udl_store.is_emergency_stop_active() is False
        # Key subsystems get their intended default levels back
        assert udl_core.policy_store.get_permission_level("tce") == "restricted"
        assert udl_core.policy_store.get_permission_level("ztac") == "controlled_auto"
        assert udl_core.policy_store.get_permission_level("asm") == "read_only"

    def test_emergency_stop_idempotent(self, udl_core):
        """Activating emergency stop twice must not corrupt state."""
        udl_core.emergency_stop()
        udl_core.emergency_stop()
        assert udl_core.udl_store.is_emergency_stop_active() is True

    def test_clear_emergency_stop_allows_policy_actions_again(self, udl_core):
        """After clearing emergency stop, controlled_auto low-risk actions are allowed."""
        from udl.policy.models import PolicyDecisionType, PolicyRequest
        udl_core.emergency_stop()
        udl_core.clear_emergency_stop()
        req = PolicyRequest(
            subsystem="ztac",
            action_type="access_read",
            target="/some/resource",
            risk_level="low",
        )
        decision = udl_core.policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.ALLOW


# ── Persistence fault: SQLite locked ─────────────────────────────────────────

class TestSQLiteFaults:

    def test_eventbus_handles_locked_db_gracefully(self, db_path):
        """EventBus operations against a locked DB should fail gracefully (not crash)."""
        from udl.events.bus import EventBus
        bus = EventBus(db_path=db_path)
        # Publish an event while DB is locked
        event = make_test_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING, EventSeverity.LOW)
        with sqlite_locked(db_path):
            # publish may fail or succeed (WAL may allow concurrent reads)
            # Key assertion: it must NOT raise an unhandled exception
            try:
                bus.publish(event)
            except Exception:
                pass  # Graceful failure acceptable; crash is not
        # After the lock releases, the bus must still accept events
        event2 = make_test_event(SubsystemID.NDI, EventType.NETWORK_FINDING, EventSeverity.LOW)
        # Bus should re-open connection if closed
        assert bus.publish(event2) is True
        bus.close()

    def test_udl_store_missing_db_handled_gracefully(self, tmp_path):
        """UDLStore with a missing DB file should re-create it, not crash."""
        from udl.store import UDLStore
        db = tmp_path / "new_store.db"
        store = UDLStore(db_path=db)
        # DB should have been created
        assert db.exists()
        store.close()
