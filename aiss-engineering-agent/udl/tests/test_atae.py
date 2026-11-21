"""Tests for ATAE — AI Threat Analysis Engine.

Verifies: event subscription, correlation, hypothesis generation,
explanation building, safety rule (no automatic containment).
"""

from __future__ import annotations

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent


class TestAtaeEventSubscription:
    """Tests for event subscription."""

    @pytest.mark.skipif(
        __import__("sys").platform == "win32",
        reason="ATAE analysis background thread conflicts with pytest on Windows",
    )
    def test_starts_and_subscribes(self, atae, event_bus):
        atae.start()
        # Publish an event
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            payload={"description": "Suspicious process"},
        ))
        # Wait for buffering
        import time
        time.sleep(0.1)

        # Buffer should have the event
        assert len(atae._event_buffer) >= 1
        atae.stop()

    @pytest.mark.skipif(
        __import__("sys").platform == "win32",
        reason="ATAE analysis background thread conflicts with pytest on Windows",
    )
    def test_stops_and_unsubscribes(self, atae):
        atae.start()
        atae.stop()
        assert atae._running is False
        assert len(atae._unsubscribe_fns) == 0


class TestAtaeHypothesisGeneration:
    """Tests for threat hypothesis generation."""

    def test_correlated_events_produce_hypothesis(self, atae):
        """Multiple correlated events should produce a hypothesis."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="corr-1",
                payload={"description": "Finding A"},
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="corr-1",
                payload={"description": "Finding B"},
            ),
        ]

        hypotheses = atae.run_analysis_cycle_with_events(events)
        assert len(hypotheses) >= 1
        assert hypotheses[0].status == "explained"
        assert len(hypotheses[0].evidence_ids) >= 2

    def test_single_event_no_hypothesis(self, atae):
        """A single low-severity event should not produce a hypothesis."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
            ),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        assert len(hypotheses) == 0

    def test_hypothesis_confidence_in_range(self, atae):
        """Confidence should be between 0 and 1."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="corr-2",
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.CRITICAL,
                correlation_id="corr-2",
            ),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        assert 0.0 <= hypotheses[0].confidence <= 1.0

    def test_explanation_cites_evidence(self, atae):
        """Explanation should cite at least 2 evidence records."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="corr-3",
                payload={"description": "Process injection"},
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="corr-3",
                payload={"description": "C2 beacon"},
            ),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        assert hypotheses[0].explanation != ""
        assert "2" in hypotheses[0].explanation or "correlated" in hypotheses[0].explanation.lower()

    def test_no_containment_triggered(self, atae, event_bus):
        """ATAE must NOT publish CONTAINMENT_ACTION events."""
        received = []
        event_bus.subscribe(SubsystemID.ATAE, lambda e: received.append(e))

        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.CRITICAL,
                correlation_id="corr-4",
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.CRITICAL,
                correlation_id="corr-4",
            ),
        ]
        atae.run_analysis_cycle_with_events(events)

        # ATAE should publish THREAT_RANKED, NOT CONTAINMENT_ACTION
        assert any(r.event_type == EventType.THREAT_RANKED for r in received)
        assert not any(r.event_type == EventType.CONTAINMENT_ACTION for r in received)
