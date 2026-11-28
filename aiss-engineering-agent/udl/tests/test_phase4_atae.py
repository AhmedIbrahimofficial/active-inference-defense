"""Phase 4 — ATAE deepening tests.

Covers:
- ATAE now subscribes to USR events (D-MED-03 fix)
- Hypothesis status transitions (active → explained → unexplained)
- Threat graph node eviction when exceeding MAX_GRAPH_NODES
- run_analysis_cycle_with_events produces ranked output
- ATAE never triggers ContainmentAction (safety invariant — extended)
"""

from __future__ import annotations

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)


def _make_event(source, event_type, severity=EventSeverity.HIGH, corr="test-corr"):
    return UnifiedSecurityEvent(
        source_subsystem=source,
        event_type=event_type,
        severity=severity,
        correlation_id=corr,
        payload={"description": "test finding"},
    )


class TestAtaeUsrSubscription:
    """D-MED-03 fix: ATAE must subscribe to USR events."""

    def test_atae_subscribes_to_usr_events(self, atae, event_bus):
        """After start(), ATAE's subscriber list must include SubsystemID.USR."""
        atae.start()
        # USR events must be accepted into ATAE's buffer
        usr_event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.USR,
            event_type=EventType.SECURITY_STATE_UPDATED,
            severity=EventSeverity.INFO,
            payload={"posture": "elevated"},
        )
        event_bus.publish(usr_event)
        # Give event a chance to arrive (subscriber called synchronously in EventBus)
        with atae._event_buffer_lock:
            buffered = list(atae._event_buffer)
        usr_in_buffer = any(e.source_subsystem == SubsystemID.USR for e in buffered)
        assert usr_in_buffer, "ATAE must buffer USR events after subscribing to USR"
        atae.stop()

    @pytest.mark.skipif(
        __import__("sys").platform == "win32",
        reason="Background thread start causes psutil conflict under pytest on Windows",
    )
    def test_atae_subscribes_to_all_10_subsystems(self, atae, event_bus):
        """ATAE should subscribe to all 10 subsystems including USR."""
        atae.start()
        assert len(atae._unsubscribe_fns) == 10, (
            f"Expected 10 subscriptions (all subsystems + USR), got {len(atae._unsubscribe_fns)}"
        )
        atae.stop()


class TestAtaeHypothesisQuality:
    """Hypothesis generation and explanation quality."""

    def test_unexplained_hypothesis_requires_fewer_than_2_events(self, atae):
        """Single-event correlation produces 'unexplained' hypothesis."""
        events = [_make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING)]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        # Single event: may produce 0 or 1 hypothesis (1 high-sev event meets min threshold)
        # If produced, it must have no explanation
        for h in hypotheses:
            if len(h.evidence_ids) < 2:
                assert h.status == "unexplained"

    def test_explained_hypothesis_has_non_empty_explanation(self, atae):
        """Multi-event correlation with 2+ events produces 'explained' hypothesis."""
        events = [
            _make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING),
            _make_event(SubsystemID.NDI, EventType.NETWORK_FINDING),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        explained = [h for h in hypotheses if h.status == "explained"]
        assert len(explained) >= 1
        for h in explained:
            assert len(h.explanation) > 0

    def test_hypothesis_confidence_between_0_and_1(self, atae):
        """Confidence must always be a float in [0, 1]."""
        events = [
            _make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING, corr="conf-test"),
            _make_event(SubsystemID.ISP, EventType.IDENTITY_FINDING, corr="conf-test"),
            _make_event(SubsystemID.NDI, EventType.NETWORK_FINDING, corr="conf-test"),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        for h in hypotheses:
            assert 0.0 <= h.confidence <= 1.0, f"Confidence out of range: {h.confidence}"

    def test_critical_severity_produces_critical_risk_level(self, atae):
        """Events with CRITICAL severity should produce a critical-risk hypothesis."""
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.CRITICAL,
                correlation_id="crit-test",
                payload={"description": "critical finding"},
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.CRITICAL,
                correlation_id="crit-test",
                payload={"description": "critical finding 2"},
            ),
        ]
        hypotheses = atae.run_analysis_cycle_with_events(events)
        critical = [h for h in hypotheses if h.risk_level == "critical"]
        assert len(critical) >= 1

    def test_no_containment_action_triggered(self, atae, event_bus):
        """ATAE must never publish a ContainmentAction event — safety invariant."""
        received_containment = []
        event_bus.subscribe(
            SubsystemID.TCE,
            lambda e: received_containment.append(e)
            if e.event_type == EventType.CONTAINMENT_ACTION else None,
        )

        events = [
            _make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING,
                        severity=EventSeverity.CRITICAL, corr="no-contain"),
            _make_event(SubsystemID.NDI, EventType.NETWORK_FINDING,
                        severity=EventSeverity.CRITICAL, corr="no-contain"),
        ]
        atae.run_analysis_cycle_with_events(events)
        assert len(received_containment) == 0, (
            "ATAE must NEVER trigger ContainmentAction — safety invariant violated"
        )

    def test_hypotheses_persisted_to_db(self, atae):
        events = [
            _make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING, corr="persist-test"),
            _make_event(SubsystemID.ASM, EventType.VULNERABILITY_FOUND, corr="persist-test"),
        ]
        atae.run_analysis_cycle_with_events(events)
        rows = atae.conn.execute(
            "SELECT COUNT(*) as c FROM atae_hypotheses"
        ).fetchone()
        assert rows["c"] >= 1


class TestAtaeThreatGraph:
    """Threat graph management."""

    def test_graph_updated_with_events(self, atae):
        if atae._graph is None:
            pytest.skip("NetworkX not available")
        events = [
            _make_event(SubsystemID.ETD, EventType.BEHAVIOR_FINDING, corr="graph-test"),
        ]
        nodes_before = atae._graph.number_of_nodes()
        atae.run_analysis_cycle_with_events(events)
        nodes_after = atae._graph.number_of_nodes()
        assert nodes_after > nodes_before

    def test_graph_eviction_keeps_node_count_bounded(self, atae):
        """Exceeding MAX_GRAPH_NODES triggers eviction, keeping graph bounded."""
        if atae._graph is None:
            pytest.skip("NetworkX not available")
        from udl.subsystems.atae.engine import MAX_GRAPH_NODES

        # Flood with events from many different correlations
        events = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id=f"flood-{i}",
                payload={},
            )
            for i in range(MAX_GRAPH_NODES + 100)
        ]
        atae._update_graph(events)
        assert atae._graph.number_of_nodes() <= MAX_GRAPH_NODES + 50, (
            "Threat graph must not grow unboundedly past MAX_GRAPH_NODES"
        )
