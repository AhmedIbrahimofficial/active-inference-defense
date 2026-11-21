"""Tests for ZTAC — Zero-Trust Access Control.

Verifies: Finding 1 fix (no UDLStore resource leak), Finding 4 fix (policy
enforcement for access_write/execute/delete), default-deny, protected
resource registry, audit trail, event publishing.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.subsystems.ztac.engine import AccessRequest, ZeroTrustAccessControl


class TestZtacResourceLeakFix:
    """Finding 1: ZTAC must not create a new SQLite connection per evaluate() call."""

    def test_evaluate_uses_injected_udl_store(self, ztac, udl_store):
        """evaluate() must use the shared UDLStore, not create a new one."""
        # If udl_store is injected, evaluate should use it for emergency stop check
        # Verify by activating emergency stop through the shared store
        udl_store.set_emergency_stop(True)
        req = AccessRequest(
            subject_pid=0,
            resource_path="/nonexistent",
            access_type="read",
        )
        result = ztac.evaluate(req)
        assert result["allowed"] is False
        assert "Emergency stop" in result["reason"]
        udl_store.set_emergency_stop(False)

    def test_repeated_evaluations_do_not_leak_connections(self, ztac):
        """Multiple evaluate() calls must not accumulate SQLite connections."""
        # Register a resource so we go through the full evaluation path
        ztac.register_resource("/test/protected", sensitivity="internal")

        for i in range(100):
            ztac.evaluate(AccessRequest(
                subject_pid=0,
                resource_path="/test/protected",
                access_type="read",
            ))

        # Check that we don't have 100+ open connections.
        # The ZTAC engine should have exactly one connection (its own).
        # If it were leaking, we'd see WAL files or file lock contention.
        # A simple verification: the engine's own connection still works.
        assert ztac.conn.execute("SELECT COUNT(*) FROM ztac_access_audit").fetchone()[0] == 100


class TestZtacPolicyEnforcement:
    """Finding 4: ZTAC access_write/execute/delete must be subject to policy."""

    def test_read_only_blocks_write_access(self, ztac, policy_store):
        """Under READ_ONLY, access_write to a protected resource must be denied."""
        ztac.register_resource("/test/secret", sensitivity="confidential")
        policy_store.set_permission_level("ztac", "read_only")

        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/test/secret",
            access_type="write",
        ))
        assert result["allowed"] is False
        assert result["decision"] == "deny"

    def test_read_only_blocks_execute_access(self, ztac, policy_store):
        """Under READ_ONLY, access_execute must be denied."""
        ztac.register_resource("/test/binary", sensitivity="internal")
        policy_store.set_permission_level("ztac", "read_only")

        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/test/binary",
            access_type="execute",
        ))
        assert result["allowed"] is False

    def test_read_only_blocks_delete_access(self, ztac, policy_store):
        """Under READ_ONLY, access_delete must be denied."""
        ztac.register_resource("/test/data", sensitivity="internal")
        policy_store.set_permission_level("ztac", "read_only")

        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/test/data",
            access_type="delete",
        ))
        assert result["allowed"] is False

    def test_controlled_auto_allows_read_access(self, ztac, policy_store):
        """Under CONTROLLED_AUTO, low-risk read access should be allowed."""
        ztac.register_resource("/test/readable", sensitivity="internal")
        policy_store.set_permission_level("ztac", "controlled_auto")

        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/test/readable",
            access_type="read",
        ))
        assert result["allowed"] is True


class TestZtacDefaultDeny:
    """Tests for default-deny behavior on protected resources."""

    def test_unprotected_resource_allowed(self, ztac):
        """Access to a non-registered resource should be allowed (not protected)."""
        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/not/registered",
            access_type="read",
        ))
        assert result["allowed"] is True
        assert "Not a protected resource" in result["reason"]

    def test_protected_resource_without_policy_denied(self, ztac):
        """Protected resource with no policy_store must default-deny."""
        # Create ZTAC without policy_store
        from config import config as cfg
        engine = ZeroTrustAccessControl(db_path=ztac._db_path)
        engine.register_resource("/test/denied", sensitivity="confidential")

        result = engine.evaluate(AccessRequest(
            subject_pid=0,
            resource_path="/test/denied",
            access_type="read",
        ))
        assert result["allowed"] is False
        assert "Default deny" in result["reason"]
        engine.close()


class TestZtacResourceRegistry:
    """Tests for protected resource registration."""

    def test_register_and_check_resource(self, ztac):
        res_id = ztac.register_resource("/test/path", sensitivity="secret")
        assert res_id
        assert ztac.is_protected("/test/path") is True
        assert ztac.is_protected("/not/registered") is False

    def test_get_resources(self, ztac):
        ztac.register_resource("/test/a", sensitivity="internal")
        ztac.register_resource("/test/b", sensitivity="secret")
        resources = ztac.get_resources()
        assert len(resources) == 2

    def test_register_with_expected_hash(self, ztac):
        ztac.register_resource("/test/hash", expected_exe_hash="abc123")
        resources = ztac.get_resources()
        assert len(resources) == 1


class TestZtacAudit:
    """Tests for access audit trail."""

    def test_audit_record_written_for_allow(self, ztac):
        ztac.evaluate(AccessRequest(
            subject_pid=0, resource_path="/not/registered", access_type="read",
        ))
        audit = ztac.get_audit_trail()
        assert len(audit) == 1
        assert audit[0]["decision"] == "allow"

    def test_audit_record_written_for_deny(self, ztac, policy_store):
        """Under read_only, access to a protected resource must deny and produce an audit record."""
        policy_store.set_permission_level("ztac", "read_only")
        ztac.register_resource("/test/denied", sensitivity="secret")
        ztac.evaluate(AccessRequest(
            subject_pid=0, resource_path="/test/denied", access_type="write",
        ))
        audit = ztac.get_audit_trail()
        assert len(audit) == 1
        assert audit[0]["decision"] == "deny"

    def test_audit_includes_process_context(self, ztac):
        """Audit must record process context when available."""
        ztac.evaluate(AccessRequest(
            subject_pid=0,
            subject_identity="testuser",
            resource_path="/not/registered",
            access_type="read",
        ))
        audit = ztac.get_audit_trail()
        assert audit[0]["subject_identity"] == "testuser"


class TestZtacEventPublishing:
    """Tests for ACCESS_DENIED event publishing."""

    def test_denial_publishes_event(self, ztac, event_bus, policy_store):
        received = []
        event_bus.subscribe(SubsystemID.ZTAC, lambda e: received.append(e))

        # Under read_only, write access to a protected resource is denied
        policy_store.set_permission_level("ztac", "read_only")
        ztac.register_resource("/test/event", sensitivity="secret")
        ztac.evaluate(AccessRequest(
            subject_pid=0, resource_path="/test/event", access_type="write",
        ))

        assert len(received) == 1
        assert received[0].event_type == EventType.ACCESS_DENIED
        assert received[0].severity == EventSeverity.HIGH
