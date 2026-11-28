"""Phase 6 — API route tests for new endpoints (workflows, event purge, subsystem status, auth).

All requests include the X-AISS-UDL-Key header for authentication.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from udl.api.routes import init_udl, router


@pytest.fixture
def client(db_path):
    """TestClient with UDL routes and API key auth."""
    from udl.udl_core import UDLCore
    from udl.auth import get_current_key

    core = UDLCore(db_path=db_path)
    core.usr.start()
    core.usr.update_security_state()

    init_udl(core.event_bus, core.policy_store, core.udl_store, udl_core=core)

    app = FastAPI()
    app.include_router(router)

    api_key = get_current_key()

    with TestClient(app) as c:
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


class TestApiAuthInfo:

    def test_auth_info_returns_metadata(self, client):
        """GET /api/udl/auth/info returns key metadata."""
        resp = client.get("/api/udl/auth/info")
        assert resp.status_code == 200
        data = resp.json()
        assert "key_source" in data
        assert "fingerprint" in data
        assert "header_name" in data
        assert data["header_name"] == "X-AISS-UDL-Key"
        assert data["query_param"] == "udl_key"

    def test_request_without_key_returns_401(self, db_path):
        """Requests without API key must return 401."""
        from udl.udl_core import UDLCore
        core = UDLCore(db_path=db_path)
        core.usr.start()
        init_udl(core.event_bus, core.policy_store, core.udl_store, udl_core=core)

        app = FastAPI()
        app.include_router(router)

        with TestClient(app) as c:
            resp = c.get("/api/udl/state")
            assert resp.status_code == 401
            assert "API key" in resp.json()["detail"]

        core.usr.stop()
        core.stop()

    def test_request_with_wrong_key_returns_401(self, db_path):
        """Requests with wrong API key must return 401."""
        from udl.udl_core import UDLCore
        core = UDLCore(db_path=db_path)
        core.usr.start()
        init_udl(core.event_bus, core.policy_store, core.udl_store, udl_core=core)

        app = FastAPI()
        app.include_router(router)

        with TestClient(app) as c:
            resp = c.get("/api/udl/state", headers={"X-AISS-UDL-Key": "wrong-key"})
            assert resp.status_code == 401

        core.usr.stop()
        core.stop()

    def test_request_with_query_param_key_works(self, db_path):
        """API key can also be passed via ?udl_key= query parameter."""
        from udl.udl_core import UDLCore
        from udl.auth import get_current_key
        core = UDLCore(db_path=db_path)
        core.usr.start()
        init_udl(core.event_bus, core.policy_store, core.udl_store, udl_core=core)

        app = FastAPI()
        app.include_router(router)

        api_key = get_current_key()
        with TestClient(app) as c:
            resp = c.get(f"/api/udl/state?udl_key={api_key}")
            assert resp.status_code == 200

        core.usr.stop()
        core.stop()


class TestApiWorkflows:

    def test_get_workflows_empty(self, client):
        """GET /api/udl/workflows returns active workflows (empty initially)."""
        resp = client.get("/api/udl/workflows")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_get_workflow_not_found(self, client):
        """GET /api/udl/workflows/{nonexistent} returns 404."""
        resp = client.get("/api/udl/workflows/nonexistent-id")
        assert resp.status_code == 404

    def test_create_and_advance_workflow(self, client):
        """Create an incident via the store, then use API to create and advance a workflow."""
        # We need to access the UDL core to create an incident
        from udl.api.routes import _udl_core
        assert _udl_core is not None

        # Create an incident
        inc_id = _udl_core.udl_store.create_incident("API test incident", severity="high")

        # Create a workflow via the engine
        wf_id = _udl_core.usr.workflow_engine.create_workflow(inc_id, actor="api_test")

        # Get the workflow via API
        resp = client.get(f"/api/udl/workflows/{wf_id}")
        assert resp.status_code == 200
        assert resp.json()["state"] == "initiated"

        # Advance to triaged via API
        resp = client.post(
            f"/api/udl/workflows/{wf_id}/advance",
            json={"stage": "triaged", "actor": "api_test", "note": "API triage"},
        )
        assert resp.status_code == 200
        assert resp.json()["state"] == "triaged"

    def test_advance_invalid_stage_returns_400(self, client):
        from udl.api.routes import _udl_core
        inc_id = _udl_core.udl_store.create_incident("bad stage test", severity="low")
        wf_id = _udl_core.usr.workflow_engine.create_workflow(inc_id)

        resp = client.post(
            f"/api/udl/workflows/{wf_id}/advance",
            json={"stage": "nonexistent_stage"},
        )
        assert resp.status_code == 400

    def test_advance_invalid_transition_returns_409(self, client):
        from udl.api.routes import _udl_core
        inc_id = _udl_core.udl_store.create_incident("bad transition test", severity="low")
        wf_id = _udl_core.usr.workflow_engine.create_workflow(inc_id)

        # initiated → closed is invalid
        resp = client.post(
            f"/api/udl/workflows/{wf_id}/advance",
            json={"stage": "closed"},
        )
        assert resp.status_code == 409


class TestApiEventPurge:

    def test_purge_events(self, client):
        """POST /api/udl/events/purge should return deleted count."""
        # Seed some events
        from udl.api.routes import _udl_core
        from udl.events.models import SubsystemID, EventType, EventSeverity, UnifiedSecurityEvent
        for i in range(10):
            _udl_core.event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                severity=EventSeverity.INFO,
                payload={"n": i},
            ))

        resp = client.post("/api/udl/events/purge", json={"keep": 5})
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert data["deleted"] == 5
        assert data["remaining"] == 5


class TestApiSubsystemStatus:

    def test_get_subsystem_status(self, client):
        """GET /api/udl/subsystems/{id}/status returns status info."""
        resp = client.get("/api/udl/subsystems/etd/status")
        assert resp.status_code == 200
        data = resp.json()
        assert data["subsystem_id"] == "etd"
        assert "permission_level" in data
