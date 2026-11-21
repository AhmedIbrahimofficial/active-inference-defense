"""Tests for the UDL shared store — persistence for incidents,
security state, module health, and emergency stop.
"""

from __future__ import annotations

import pytest


class TestUDLStoreEmergencyStop:
    """Tests for emergency stop state."""

    def test_emergency_stop_inactive_by_default(self, udl_store):
        assert udl_store.is_emergency_stop_active() is False

    def test_activate_emergency_stop(self, udl_store):
        udl_store.set_emergency_stop(True)
        assert udl_store.is_emergency_stop_active() is True

    def test_deactivate_emergency_stop(self, udl_store):
        udl_store.set_emergency_stop(True)
        assert udl_store.is_emergency_stop_active() is True
        udl_store.set_emergency_stop(False)
        assert udl_store.is_emergency_stop_active() is False


class TestUDLStoreIncidents:
    """Tests for incident lifecycle."""

    def test_create_incident(self, udl_store):
        inc_id = udl_store.create_incident(
            description="Suspicious process detected",
            severity="high",
            source_subsystem="etd",
            correlation_id="corr-1",
        )
        assert inc_id  # non-empty string

        inc = udl_store.get_incident(inc_id)
        assert inc is not None
        assert inc["state"] == "detected"
        assert inc["severity"] == "high"
        assert inc["description"] == "Suspicious process detected"
        assert inc["source_subsystem"] == "etd"
        assert inc["correlation_id"] == "corr-1"

    def test_get_nonexistent_incident(self, udl_store):
        assert udl_store.get_incident("nonexistent-id") is None

    def test_update_incident_state(self, udl_store):
        inc_id = udl_store.create_incident(description="Test", severity="medium")
        udl_store.update_incident_state(inc_id, "investigating")

        inc = udl_store.get_incident(inc_id)
        assert inc["state"] == "investigating"

    def test_get_incidents_filtered_by_state(self, udl_store):
        id1 = udl_store.create_incident(description="A", severity="low")
        id2 = udl_store.create_incident(description="B", severity="high")
        udl_store.update_incident_state(id2, "investigating")

        investigating = udl_store.get_incidents(state="investigating")
        assert len(investigating) == 1
        assert investigating[0]["description"] == "B"

    def test_get_incidents_limit(self, udl_store):
        for i in range(10):
            udl_store.create_incident(description=f"Incident {i}", severity="low")

        incidents = udl_store.get_incidents(limit=3)
        assert len(incidents) == 3


class TestUDLStoreSecurityState:
    """Tests for SecurityState snapshots."""

    def test_save_and_retrieve_security_state(self, udl_store):
        row_id = udl_store.save_security_state(
            posture="secure",
            risk_level="low",
            active_incidents=0,
            active_subsystems=["ztac", "etd"],
            subsystem_health={"ztac": "healthy", "etd": "healthy"},
        )
        assert row_id > 0

        state = udl_store.get_latest_security_state()
        assert state is not None
        assert state["posture"] == "secure"
        assert state["risk_level"] == "low"
        assert state["active_incidents"] == 0
        assert "ztac" in state["active_subsystems"]
        assert state["sse_published"] == 0

    def test_latest_state_is_most_recent(self, udl_store):
        udl_store.save_security_state(
            posture="secure", risk_level="low", active_incidents=0,
            active_subsystems=[], subsystem_health={},
        )
        udl_store.save_security_state(
            posture="critical", risk_level="critical", active_incidents=3,
            active_subsystems=["etd"], subsystem_health={"etd": "healthy"},
        )

        state = udl_store.get_latest_security_state()
        assert state["posture"] == "critical"
        assert state["active_incidents"] == 3

    def test_mark_security_state_published(self, udl_store):
        row_id = udl_store.save_security_state(
            posture="secure", risk_level="low", active_incidents=0,
            active_subsystems=[], subsystem_health={},
        )
        assert udl_store.get_latest_security_state()["sse_published"] == 0

        udl_store.mark_security_state_published(row_id)
        assert udl_store.get_latest_security_state()["sse_published"] == 1

    def test_no_state_returns_none(self, udl_store):
        assert udl_store.get_latest_security_state() is None


class TestUDLStoreModuleHealth:
    """Tests for module health records."""

    def test_save_and_retrieve_module_health(self, udl_store):
        udl_store.save_module_health(
            subsystem_id="etd", status="healthy",
            sse_integration="down", consecutive_failures=0,
        )
        udl_store.save_module_health(
            subsystem_id="ztac", status="degraded",
            sse_integration="down", consecutive_failures=2,
        )

        records = udl_store.get_module_health()
        assert len(records) == 2

        # Should return the latest per subsystem
        etd = [r for r in records if r["subsystem_id"] == "etd"][0]
        assert etd["status"] == "healthy"
        assert etd["sse_integration"] == "down"

    def test_latest_health_per_subsystem(self, udl_store):
        udl_store.save_module_health(subsystem_id="etd", status="healthy")
        udl_store.save_module_health(subsystem_id="etd", status="degraded")

        records = udl_store.get_module_health()
        etd = [r for r in records if r["subsystem_id"] == "etd"][0]
        assert etd["status"] == "degraded"  # latest record
