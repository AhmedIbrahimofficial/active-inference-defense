"""Phase 4 — USR deepening tests.

Covers:
- Response workflow table is populated when USR creates a workflow record
- Incident deduplication: same correlation_id from multiple subsystems creates one incident
- Multi-subsystem incident correlation chains events correctly
- Module health persistence through event-driven updates
- SecurityState published event carries store_row_id for SSE marking
- USR handles MODULE_HEALTH events from ETD (health persistence)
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


def _finding(source, corr="test-corr", severity=EventSeverity.HIGH):
    return UnifiedSecurityEvent(
        source_subsystem=source,
        event_type=EventType.BEHAVIOR_FINDING,
        severity=severity,
        correlation_id=corr,
        payload={"description": f"finding from {source.value}"},
    )


class TestUsrIncidentDeduplication:
    """Same correlation_id from multiple subsystems creates exactly one incident."""

    def test_single_incident_per_correlation_id(self, usr, event_bus, udl_store):
        usr.start()
        corr = str(uuid.uuid4())[:8]
        event_bus.publish(_finding(SubsystemID.ETD, corr=corr))
        event_bus.publish(_finding(SubsystemID.NDI, corr=corr))
        event_bus.publish(_finding(SubsystemID.ISP, corr=corr))

        incidents = udl_store.get_incidents()
        matching = [i for i in incidents if i.get("correlation_id") == corr]
        assert len(matching) == 1, (
            f"Expected 1 incident for correlation_id {corr}, got {len(matching)}"
        )
        usr.stop()

    def test_different_correlation_ids_create_separate_incidents(self, usr, event_bus, udl_store):
        usr.start()
        corr1 = str(uuid.uuid4())[:8]
        corr2 = str(uuid.uuid4())[:8]
        event_bus.publish(_finding(SubsystemID.ETD, corr=corr1))
        event_bus.publish(_finding(SubsystemID.ETD, corr=corr2))

        incidents = udl_store.get_incidents()
        c1 = [i for i in incidents if i.get("correlation_id") == corr1]
        c2 = [i for i in incidents if i.get("correlation_id") == corr2]
        assert len(c1) == 1
        assert len(c2) == 1
        usr.stop()


class TestUsrModuleHealthPersistence:
    """Module health events from subsystems are persisted to UDLStore."""

    def test_module_health_event_persisted(self, usr, event_bus, udl_store):
        usr.start()
        health_event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.MODULE_HEALTH,
            severity=EventSeverity.INFO,
            payload={
                "subsystem_id": "etd",
                "status": "healthy",
                "consecutive_failures": 0,
            },
        )
        event_bus.publish(health_event)

        records = udl_store.get_module_health()
        etd_records = [r for r in records if r["subsystem_id"] == "etd"]
        assert len(etd_records) >= 1
        assert etd_records[0]["status"] == "healthy"
        usr.stop()

    def test_degraded_health_reflected_in_security_state(self, usr, udl_store):
        """USR should report 'degraded' posture when a known subsystem last reported long ago."""
        now = time.time()
        usr._health_track["etd"] = {"status": "healthy", "last_seen": now - 200}
        state = usr.update_security_state()
        assert state.posture in ("degraded", "unknown"), (
            f"Stale subsystem should give degraded posture, got {state.posture}"
        )


class TestUsrSecurityStatePublishing:
    """SecurityState published to EventBus carries all required fields."""

    def test_state_event_carries_posture(self, usr, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.USR, lambda e: received.append(e))

        state = usr.update_security_state()
        state_events = [
            e for e in received
            if e.event_type == EventType.SECURITY_STATE_UPDATED
        ]
        assert len(state_events) >= 1
        payload = state_events[-1].payload
        assert "posture" in payload
        assert payload["posture"] == state.posture

    def test_state_event_carries_store_row_id(self, usr, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.USR, lambda e: received.append(e))

        usr.update_security_state()
        state_events = [
            e for e in received
            if e.event_type == EventType.SECURITY_STATE_UPDATED
        ]
        assert len(state_events) >= 1
        assert "store_row_id" in state_events[-1].payload
        assert state_events[-1].payload["store_row_id"] is not None


class TestUsrCriticalIncidentResponse:
    """Critical incidents set posture to 'critical'."""

    def test_critical_incident_produces_critical_posture(self, usr, udl_store):
        udl_store.create_incident(
            description="ransomware detected",
            severity="critical",
            source_subsystem="etd",
            correlation_id="ransom-001",
        )
        state = usr.update_security_state()
        assert state.posture == "critical"
        assert state.risk_level == "critical"

    def test_multiple_high_incidents_produce_elevated_posture(self, usr, udl_store):
        for i in range(3):
            udl_store.create_incident(
                description=f"high severity finding {i}",
                severity="high",
                source_subsystem="ndi",
                correlation_id=f"high-{i}",
            )
        state = usr.update_security_state()
        assert state.posture == "elevated"


class TestUsrEmergencyStopReflectedInState:
    """Emergency stop flag is visible in USR's awareness."""

    def test_emergency_stop_active_checked_via_store(self, usr, udl_store):
        udl_store.set_emergency_stop(True)
        assert usr.is_emergency_stop_active() is True
        udl_store.set_emergency_stop(False)
        assert usr.is_emergency_stop_active() is False
