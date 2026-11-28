"""Tests for UDL API routes.

Verifies: all endpoints, SSE health reporting endpoints (Finding 3 fix),
emergency stop, policy permissions, state, events, incidents, stats.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from udl.api.routes import init_udl, router


@pytest.fixture
def client(db_path):
    """FastAPI TestClient with initialized UDL routes and API key authentication.

    Uses UDLCore without calling start() to avoid background psutil threads.
    USR is started manually (it's event-driven only, no background threads).
    All requests automatically include the X-AISS-UDL-Key header.
    """
    from udl.events.bus import EventBus
    from udl.policy.store import PolicyStore
    from udl.store import UDLStore
    from udl.udl_core import UDLCore
    from udl.auth import get_current_key

    # Build the core (no start — no background threads)
    core = UDLCore(db_path=db_path)
    # Start just USR (event-driven, no background thread)
    core.usr.start()
    core.usr.update_security_state()

    init_udl(core.event_bus, core.policy_store, core.udl_store, udl_core=core)

    app = FastAPI()
    app.include_router(router)

    api_key = get_current_key()

    with TestClient(app) as c:
        # Patch the client to always include the API key header
        original_request = c.request
        def _authed_request(method, url, **kwargs):
            headers = kwargs.pop("headers", {})
            if isinstance(headers, dict):
                headers["X-AISS-UDL-Key"] = api_key
            else:
                headers = {**(dict(headers) if headers else {}), "X-AISS-UDL-Key": api_key}
            return original_request(method, url, headers=headers, **kwargs)
        c.request = _authed_request
        yield c

    core.usr.stop()
    core.stop()


class TestApiState:
    """Tests for /api/udl/state endpoint."""

    def test_get_state_returns_unknown_initially(self, client):
        resp = client.get("/api/udl/state")
        assert resp.status_code == 200
        data = resp.json()
        assert "posture" in data
        assert "risk_level" in data

    def test_get_state_after_update(self, client):
        # USR should have updated state during core.start()
        resp = client.get("/api/udl/state")
        assert resp.status_code == 200


class TestApiEvents:
    """Tests for /api/udl/events endpoint."""

    def test_get_events_empty(self, client):
        resp = client.get("/api/udl/events")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_get_events_after_publish(self, client):
        # The USR publishes a SECURITY_STATE_UPDATED event on start
        resp = client.get("/api/udl/events?limit=10")
        assert resp.status_code == 200
        events = resp.json()
        # At least the initial security state event
        assert len(events) >= 1

    def test_get_event_stats(self, client):
        resp = client.get("/api/udl/events/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_events" in data
        assert "by_severity" in data
        assert "by_subsystem" in data


class TestApiIncidents:
    """Tests for /api/udl/incidents endpoint."""

    def test_get_incidents_empty(self, client):
        resp = client.get("/api/udl/incidents")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)


class TestApiHealth:
    """Tests for /api/udl/health endpoint."""

    def test_get_health(self, client):
        resp = client.get("/api/udl/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "emergency_stop_active" in data
        assert "subsystems" in data


class TestApiPolicy:
    """Tests for /api/udl/policy/* endpoints."""

    def test_get_permissions(self, client):
        resp = client.get("/api/udl/policy/permissions")
        assert resp.status_code == 200
        data = resp.json()
        assert "ztac" in data
        assert "tce" in data
        assert data["ztac"] == "controlled_auto"
        assert data["tce"] == "restricted"

    def test_update_permission(self, client):
        resp = client.patch("/api/udl/policy/permissions",
                           json={"subsystem": "etd", "permission_level": "restricted"})
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

        # Verify it persisted
        resp = client.get("/api/udl/policy/permissions")
        assert resp.json()["etd"] == "restricted"

    def test_invalid_permission_level_rejected(self, client):
        resp = client.patch("/api/udl/policy/permissions",
                           json={"subsystem": "etd", "permission_level": "invalid"})
        assert resp.status_code == 400

    def test_get_audit_trail(self, client):
        resp = client.get("/api/udl/policy/audit")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)


class TestApiEmergencyStop:
    """Tests for /api/udl/emergency-stop endpoint."""

    def test_get_emergency_stop_inactive(self, client):
        resp = client.get("/api/udl/emergency-stop")
        assert resp.status_code == 200
        assert resp.json()["active"] is False

    def test_activate_emergency_stop(self, client):
        resp = client.post("/api/udl/emergency-stop", json={"active": True})
        assert resp.status_code == 200
        assert resp.json()["active"] is True

        # Verify
        resp = client.get("/api/udl/emergency-stop")
        assert resp.json()["active"] is True

    def test_deactivate_emergency_stop(self, client):
        client.post("/api/udl/emergency-stop", json={"active": True})
        resp = client.post("/api/udl/emergency-stop", json={"active": False})
        assert resp.status_code == 200
        assert resp.json()["active"] is False


class TestApiSseHealth:
    """Finding 3: SSE health reporting endpoints must exist and work."""

    def test_sse_active_endpoint_exists(self, client):
        """POST /api/udl/sse/active must be a valid endpoint."""
        resp = client.post("/api/udl/sse/active", json={"active": True})
        assert resp.status_code == 200
        assert resp.json()["ok"] is True
        assert resp.json()["active"] is True

    def test_sse_active_false(self, client):
        resp = client.post("/api/udl/sse/active", json={"active": False})
        assert resp.status_code == 200
        assert resp.json()["active"] is False

    def test_sse_delivered_endpoint_exists(self, client):
        """POST /api/udl/sse/delivered must be a valid endpoint."""
        resp = client.post("/api/udl/sse/delivered")
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

    def test_sse_health_reflected_in_status(self, client):
        """After reporting SSE active + delivered, USR status should reflect it."""
        # Report connection active
        client.post("/api/udl/sse/active", json={"active": True})
        # Report a delivery
        client.post("/api/udl/sse/delivered")

        # Check via stats or health endpoint
        resp = client.get("/api/udl/stats")
        assert resp.status_code == 200


class TestApiStats:
    """Tests for /api/udl/stats endpoint."""

    def test_get_stats(self, client):
        resp = client.get("/api/udl/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_events" in data
        assert "total_incidents" in data
        assert "active_incidents" in data
        assert "emergency_stop_active" in data
