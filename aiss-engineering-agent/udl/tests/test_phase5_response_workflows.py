"""Phase 5 — Response workflow and event retention tests.

Covers:
- ResponseWorkflowEngine: create_workflow, advance, invalid transitions
- USR creates a workflow automatically when an incident is created
- Workflow stages: initiated → triaged → contained → remediated → verified → closed
- Escalation path: any stage → escalated → triaged or closed
- EventBus event retention: purge_old_events respects cap
- EventBus max_events configuration
"""

from __future__ import annotations

import uuid

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.subsystems.usr.response_workflows import (
    ResponseWorkflowEngine,
    WorkflowError,
    WorkflowStage,
)


# ── Response workflow state machine ──────────────────────────────────────────

class TestResponseWorkflowCreation:

    def test_create_workflow(self, udl_store):
        inc_id = udl_store.create_incident("test incident", severity="high")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id, actor="test")
        wf = engine.get_workflow(wf_id)
        assert wf is not None
        assert wf["state"] == WorkflowStage.INITIATED.value
        assert wf["incident_id"] == inc_id
        assert len(wf["actions"]) == 1
        assert wf["actions"][0]["stage"] == "initiated"

    def test_get_workflow_not_found(self, udl_store):
        engine = ResponseWorkflowEngine(udl_store)
        assert engine.get_workflow("nonexistent") is None

    def test_get_workflows_for_incident(self, udl_store):
        inc_id = udl_store.create_incident("multi wf", severity="medium")
        engine = ResponseWorkflowEngine(udl_store)
        engine.create_workflow(inc_id)
        engine.create_workflow(inc_id)
        wfs = engine.get_workflows_for_incident(inc_id)
        assert len(wfs) == 2


class TestResponseWorkflowTransitions:

    def test_happy_path(self, udl_store):
        inc_id = udl_store.create_incident("happy path", severity="high")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id)
        engine.advance(wf_id, WorkflowStage.TRIAGED, note="analyzed by ATAE")
        engine.advance(wf_id, WorkflowStage.CONTAINED, note="TCE quarantined")
        engine.advance(wf_id, WorkflowStage.REMEDIATED, note="DRR restored")
        engine.advance(wf_id, WorkflowStage.VERIFIED, note="ETD confirmed clean")
        engine.advance(wf_id, WorkflowStage.CLOSED, note="resolved")
        wf = engine.get_workflow(wf_id)
        assert wf["state"] == WorkflowStage.CLOSED.value
        assert len(wf["actions"]) == 6

    def test_escalation_from_triaged(self, udl_store):
        inc_id = udl_store.create_incident("escalate", severity="critical")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id)
        engine.advance(wf_id, WorkflowStage.TRIAGED)
        engine.advance(wf_id, WorkflowStage.ESCALATED, note="containment failed")
        wf = engine.get_workflow(wf_id)
        assert wf["state"] == WorkflowStage.ESCALATED.value

    def test_escalated_to_triaged(self, udl_store):
        inc_id = udl_store.create_incident("re-triage", severity="high")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id)
        engine.advance(wf_id, WorkflowStage.TRIAGED)
        engine.advance(wf_id, WorkflowStage.ESCALATED)
        engine.advance(wf_id, WorkflowStage.TRIAGED, note="re-triage after escalation")
        wf = engine.get_workflow(wf_id)
        assert wf["state"] == WorkflowStage.TRIAGED.value

    def test_invalid_transition_raises(self, udl_store):
        inc_id = udl_store.create_incident("bad transition", severity="low")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id)
        with pytest.raises(WorkflowError, match="Invalid transition"):
            engine.advance(wf_id, WorkflowStage.CLOSED)  # initiated → closed is invalid

    def test_closed_cannot_transition(self, udl_store):
        inc_id = udl_store.create_incident("closed", severity="medium")
        engine = ResponseWorkflowEngine(udl_store)
        wf_id = engine.create_workflow(inc_id)
        engine.advance(wf_id, WorkflowStage.TRIAGED)
        engine.advance(wf_id, WorkflowStage.CONTAINED)
        engine.advance(wf_id, WorkflowStage.REMEDIATED)
        engine.advance(wf_id, WorkflowStage.VERIFIED)
        engine.advance(wf_id, WorkflowStage.CLOSED)
        with pytest.raises(WorkflowError):
            engine.advance(wf_id, WorkflowStage.TRIAGED)

    def test_advance_nonexistent_workflow_raises(self, udl_store):
        engine = ResponseWorkflowEngine(udl_store)
        with pytest.raises(WorkflowError, match="not found"):
            engine.advance("nonexistent", WorkflowStage.TRIAGED)

    def test_get_active_workflows(self, udl_store):
        inc1 = udl_store.create_incident("active1", severity="high")
        inc2 = udl_store.create_incident("closed1", severity="low")
        engine = ResponseWorkflowEngine(udl_store)
        wf1 = engine.create_workflow(inc1)
        wf2 = engine.create_workflow(inc2)
        engine.advance(wf2, WorkflowStage.TRIAGED)
        engine.advance(wf2, WorkflowStage.CONTAINED)
        engine.advance(wf2, WorkflowStage.REMEDIATED)
        engine.advance(wf2, WorkflowStage.VERIFIED)
        engine.advance(wf2, WorkflowStage.CLOSED)
        active = engine.get_active_workflows()
        ids = [w["workflow_id"] for w in active]
        assert wf1 in ids
        assert wf2 not in ids


# ── USR auto-creates workflows for incidents ────────────────────────────────

class TestUsrAutoWorkflowCreation:

    def test_incident_creates_workflow(self, usr, event_bus, udl_store):
        """When USR creates an incident from a HIGH severity event, a response
        workflow should also be created automatically."""
        usr.start()
        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            correlation_id="wf-test-001",
            payload={"description": "suspicious process detected"},
        )
        event_bus.publish(event)

        incidents = udl_store.get_incidents()
        assert len(incidents) >= 1
        inc_id = incidents[-1]["incident_id"]

        wfs = usr.workflow_engine.get_workflows_for_incident(inc_id)
        assert len(wfs) >= 1, "USR must auto-create a response workflow for each new incident"
        assert wfs[0]["state"] == WorkflowStage.INITIATED.value
        usr.stop()


# ── EventBus event retention ─────────────────────────────────────────────────

class TestEventBusRetention:

    def test_purge_old_events_respects_cap(self, event_bus):
        """purge_old_events should delete events beyond the retention cap."""
        # Seed 50 events
        for i in range(50):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
                payload={"n": i},
            ))
        assert event_bus.get_event_count() == 50

        # Purge to keep only 20
        deleted = event_bus.purge_old_events(keep=20)
        assert deleted == 30
        assert event_bus.get_event_count() == 20

    def test_purge_when_under_cap_deletes_nothing(self, event_bus):
        for i in range(10):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.LOW,
                payload={},
            ))
        deleted = event_bus.purge_old_events(keep=100)
        assert deleted == 0
        assert event_bus.get_event_count() == 10

    def test_purge_keeps_most_recent(self, event_bus):
        """The most recent events must be retained after purge."""
        for i in range(30):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
                payload={"seq": i},
            ))
        event_bus.purge_old_events(keep=10)
        events = event_bus.get_events(limit=100)
        # The 10 most recent should remain (seq 20..29)
        seqs = [e["payload"].get("seq") for e in events]
        assert max(seqs) >= 29
        assert min(seqs) >= 20

    def test_max_events_config_applied(self, db_path):
        """EventBus with max_events=5 should purge to 5 on demand."""
        from udl.events.bus import EventBus
        bus = EventBus(db_path=db_path, max_events=5)
        for i in range(15):
            bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ISP,
                event_type=EventType.IDENTITY_FINDING,
                severity=EventSeverity.LOW,
                payload={"n": i},
            ))
        deleted = bus.purge_old_events()
        assert deleted == 10
        assert bus.get_event_count() == 5
        bus.close()
