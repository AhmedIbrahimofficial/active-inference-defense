"""Tests for USR — Unified Security Response.

Verifies: Finding 5 fix (no false "secure" state when subsystems haven't
reported), incident creation, event correlation, SSE health tracking.
"""

from __future__ import annotations

import time

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)


class TestUsrFalseSecureStateFix:
    """Finding 5: USR must not report "secure" when no subsystems have reported."""

    def test_no_subsystems_reports_unknown(self, usr):
        """With no incidents and no subsystem health, posture must be 'unknown'."""
        state = usr.update_security_state()
        assert state.posture == "unknown"
        assert state.risk_level == "low"

    def test_healthy_subsystems_report_secure(self, usr):
        """With all subsystems healthy and no incidents, posture should be 'secure'."""
        # Simulate subsystem health by publishing events
        for sub in [SubsystemID.ETD, SubsystemID.NDI, SubsystemID.ISP]:
            usr._handle_event(UnifiedSecurityEvent(
                source_subsystem=sub,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
            ))

        state = usr.update_security_state()
        assert state.posture == "secure"
        assert state.risk_level == "low"

    def test_incidents_report_elevated(self, usr):
        """With active incidents, posture should be 'elevated' or 'critical'."""
        # Create a high-severity incident via event
        usr._handle_event(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            payload={"description": "Suspicious process"},
        ))

        state = usr.update_security_state()
        assert state.posture == "elevated"
        assert state.risk_level == "high"

    def test_critical_incident_reports_critical(self, usr):
        """Critical incidents must produce critical posture."""
        usr._handle_event(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.CRITICAL,
            payload={"description": "Ransomware detected"},
        ))

        state = usr.update_security_state()
        assert state.posture == "critical"
        assert state.risk_level == "critical"

    def test_stale_subsystem_reports_degraded(self, usr):
        """If a subsystem hasn't reported in >120s, posture should be 'degraded'."""
        # Simulate a subsystem that reported once but is now stale
        usr._health_track["etd"] = {
            "status": "healthy",
            "last_seen": time.time() - 200,  # 200 seconds ago — stale
        }

        state = usr.update_security_state()
        assert state.posture == "degraded"


class TestUsrEventHandling:
    """Tests for event subscription and incident creation."""

    def test_usr_starts_and_subscribes(self, usr, event_bus):
        usr.start()
        # Publish a high-severity finding
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            payload={"description": "Malware behavior"},
        ))
        # USR should have created an incident
        incidents = usr._store.get_incidents()
        assert len(incidents) == 1
        assert incidents[0]["severity"] == "high"

    def test_duplicate_incident_not_created(self, usr, event_bus):
        """Duplicate events with the same correlation_id should not create new incidents."""
        usr.start()
        corr_id = "test-corr-1"
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            correlation_id=corr_id,
            payload={"description": "Finding 1"},
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            correlation_id=corr_id,
            payload={"description": "Finding 2 (duplicate)"},
        ))

        incidents = usr._store.get_incidents()
        assert len(incidents) == 1  # Only one incident for the correlation

    def test_low_severity_does_not_create_incident(self, usr, event_bus):
        """Low-severity events should not create incidents."""
        usr.start()
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
            severity=EventSeverity.INFO,
        ))

        incidents = usr._store.get_incidents()
        assert len(incidents) == 0

    def test_usr_stops_cleanly(self, usr):
        usr.start()
        usr.stop()
        assert usr._running is False


class TestUsrSseHealthTracking:
    """Tests for SSE integration health — connection and delivery tracked separately."""

    def test_sse_down_by_default(self, usr):
        """Without any SSE connection, status should be 'down'."""
        assert usr.get_sse_integration_status() == "down"

    def test_sse_active_without_delivery_is_degraded(self, usr):
        """Active connection but no delivery should be 'degraded'."""
        usr.set_sse_active(True)
        assert usr.get_sse_integration_status() == "degraded"

    def test_sse_active_with_delivery_is_healthy(self, usr):
        """Active connection with recent delivery should be 'healthy'."""
        usr.set_sse_active(True)
        usr.mark_sse_delivered()
        assert usr.get_sse_integration_status() == "healthy"

    def test_sse_lost_reports_down(self, usr):
        """Losing connection should report 'down'."""
        usr.set_sse_active(True)
        usr.mark_sse_delivered()
        assert usr.get_sse_integration_status() == "healthy"

        usr.set_sse_active(False)
        assert usr.get_sse_integration_status() == "down"

    def test_sse_delivery_expires_after_60s(self, usr):
        """Delivery older than 60s should degrade to 'degraded'."""
        usr.set_sse_active(True)
        usr.mark_sse_delivered()
        # Simulate time passing by backdating the delivery timestamp
        usr._sse_last_delivery_ts -= 61
        assert usr.get_sse_integration_status() == "degraded"

    def test_mark_sse_delivered_updates_store(self, usr, udl_store):
        """mark_sse_delivered should mark the latest security state as published."""
        # First create a security state
        usr.update_security_state()
        state = udl_store.get_latest_security_state()
        assert state["sse_published"] == 0

        usr.mark_sse_delivered()
        state = udl_store.get_latest_security_state()
        assert state["sse_published"] == 1

    def test_connection_health_and_delivery_health_independent(self, usr):
        """Connection health and delivery health must be tracked independently."""
        # Active connection, no delivery → degraded
        usr.set_sse_active(True)
        assert usr.get_sse_integration_status() == "degraded"

        # Add delivery → healthy
        usr.mark_sse_delivered()
        assert usr.get_sse_integration_status() == "healthy"

        # Lose connection → down (even though delivery happened)
        usr.set_sse_active(False)
        assert usr.get_sse_integration_status() == "down"


class TestUsrSecurityState:
    """Tests for SecurityState persistence and propagation."""

    def test_update_security_state_persists(self, usr, udl_store):
        usr.update_security_state()
        state = udl_store.get_latest_security_state()
        assert state is not None
        assert state["posture"] == "unknown"  # No subsystems reported

    def test_update_security_state_publishes_event(self, usr, event_bus):
        """update_security_state should publish a SECURITY_STATE_UPDATED event."""
        received = []
        event_bus.subscribe(SubsystemID.USR, lambda e: received.append(e))

        usr.update_security_state()

        assert len(received) == 1
        assert received[0].event_type == EventType.SECURITY_STATE_UPDATED

    def test_get_state_for_sse_returns_dict(self, usr):
        state = usr.get_state_for_sse()
        assert "security_posture" in state
        assert "active_incident_count" in state
        assert "active_subsystems" in state
        assert "risk_level" in state
        assert "event_timestamp" in state
