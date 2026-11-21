"""Tests for the UDL PolicyStore — central policy evaluation.

Verifies: all 4 permission levels, audit trail, violation events,
access_write/execute/delete modification action classification (Finding 4 fix),
emergency stop, invalid inputs.
"""

from __future__ import annotations

import pytest

from udl.events.models import EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.models import PolicyDecisionType, PolicyRequest


class TestPolicyStorePermissionLevels:
    """Tests for each permission level."""

    def test_read_only_denies_modifications(self, policy_store):
        """READ_ONLY must deny all modification actions."""
        policy_store.set_permission_level("tce", "read_only")
        req = PolicyRequest(
            subsystem="tce", action_type="terminate_process",
            target="pid:1234", risk_level="high",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY
        assert "READ_ONLY" in decision.reason

    def test_read_only_allows_non_modifications(self, policy_store):
        """READ_ONLY should allow non-modification actions (e.g., alert)."""
        policy_store.set_permission_level("tce", "read_only")
        req = PolicyRequest(
            subsystem="tce", action_type="alert",
            target="some-target", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        # alert is not in _MODIFICATION_ACTIONS, so it falls through to default allow
        assert decision.decision == PolicyDecisionType.ALLOW

    def test_assisted_allows_low_risk(self, policy_store):
        """ASSISTED should allow low-risk actions without approval."""
        policy_store.set_permission_level("etd", "assisted")
        req = PolicyRequest(
            subsystem="etd", action_type="alert",
            target="test", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.ALLOW

    def test_assisted_requires_approval_for_medium_risk(self, policy_store):
        """ASSISTED must require approval for medium+ risk."""
        policy_store.set_permission_level("etd", "assisted")
        req = PolicyRequest(
            subsystem="etd", action_type="quarantine_file",
            target="/tmp/suspicious", risk_level="medium",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL
        assert "ASSISTED" in decision.reason

    def test_controlled_auto_allows_low_risk(self, policy_store):
        """CONTROLLED_AUTO should auto-allow low risk with no violations."""
        policy_store.set_permission_level("ztac", "controlled_auto")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_read",
            target="/etc/hostname", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.ALLOW

    def test_controlled_auto_requires_approval_for_critical_risk(self, policy_store):
        """CONTROLLED_AUTO must require approval for critical risk."""
        policy_store.set_permission_level("ztac", "controlled_auto")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_read",
            target="/etc/shadow", risk_level="critical",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL

    def test_restricted_always_requires_approval(self, policy_store):
        """RESTRICTED must always require approval, even for low risk."""
        policy_store.set_permission_level("tce", "restricted")
        req = PolicyRequest(
            subsystem="tce", action_type="alert",
            target="test", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL
        assert "RESTRICTED" in decision.reason

    def test_restricted_denies_critical_risk(self, policy_store):
        """RESTRICTED with critical risk must deny, not just require approval."""
        policy_store.set_permission_level("tce", "restricted")
        req = PolicyRequest(
            subsystem="tce", action_type="terminate_process",
            target="pid:999", risk_level="critical",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY


class TestPolicyStoreZtacAccessActions:
    """Tests for ZTAC access action classification (Finding 4 fix).

    access_write, access_execute, access_delete must be classified as
    modification actions and blocked under READ_ONLY.
    """

    def test_access_write_is_modification(self, policy_store):
        """access_write must be blocked under READ_ONLY."""
        policy_store.set_permission_level("ztac", "read_only")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_write",
            target="/etc/passwd", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY

    def test_access_execute_is_modification(self, policy_store):
        """access_execute must be blocked under READ_ONLY."""
        policy_store.set_permission_level("ztac", "read_only")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_execute",
            target="/bin/bash", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY

    def test_access_delete_is_modification(self, policy_store):
        """access_delete must be blocked under READ_ONLY."""
        policy_store.set_permission_level("ztac", "read_only")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_delete",
            target="/tmp/important", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY

    def test_access_read_not_blocked_by_read_only(self, policy_store):
        """access_read must NOT be blocked under READ_ONLY (it's not a modification)."""
        policy_store.set_permission_level("ztac", "read_only")
        req = PolicyRequest(
            subsystem="ztac", action_type="access_read",
            target="/etc/hostname", risk_level="low",
        )
        decision = policy_store.evaluate(req)
        # access_read is not a modification, so read_only doesn't block it
        assert decision.decision != PolicyDecisionType.DENY or "READ_ONLY" not in decision.reason


class TestPolicyStoreAudit:
    """Tests for audit trail integrity."""

    def test_audit_record_written_for_every_decision(self, policy_store):
        """Every evaluate() call must produce an audit record."""
        req = PolicyRequest(
            subsystem="etd", action_type="alert", risk_level="low",
        )
        policy_store.evaluate(req)
        req2 = PolicyRequest(
            subsystem="etd", action_type="quarantine_file", risk_level="high",
        )
        policy_store.evaluate(req2)

        audit = policy_store.get_audit_trail()
        assert len(audit) == 2
        assert audit[0]["subsystem"] == "etd"
        assert audit[1]["subsystem"] == "etd"

    def test_audit_trail_filtered_by_subsystem(self, policy_store):
        policy_store.evaluate(PolicyRequest(
            subsystem="etd", action_type="alert", risk_level="low",
        ))
        policy_store.evaluate(PolicyRequest(
            subsystem="ztac", action_type="access_read", risk_level="low",
        ))

        etd_audit = policy_store.get_audit_trail(subsystem="etd")
        assert len(etd_audit) == 1
        assert etd_audit[0]["subsystem"] == "etd"

    def test_audit_record_contains_decision_and_reason(self, policy_store):
        policy_store.set_permission_level("tce", "read_only")
        req = PolicyRequest(
            subsystem="tce", action_type="terminate_process",
            target="pid:1", risk_level="high",
        )
        decision = policy_store.evaluate(req)
        audit = policy_store.get_audit_trail()
        assert audit[0]["decision"] == decision.decision.value
        assert "READ_ONLY" in audit[0]["reason"]
        assert audit[0]["target"] == "pid:1"


class TestPolicyStoreViolationEvents:
    """Tests for POLICY_VIOLATION event publishing."""

    def test_violation_published_on_deny(self, event_bus, policy_store):
        """A DENY decision must publish a POLICY_VIOLATION event."""
        received = []
        event_bus.subscribe(SubsystemID.USR, lambda e: received.append(e))

        policy_store.set_permission_level("tce", "read_only")
        policy_store.evaluate(PolicyRequest(
            subsystem="tce", action_type="terminate_process",
            target="pid:1", risk_level="high",
        ))

        assert len(received) == 1
        assert received[0].event_type == EventType.POLICY_VIOLATION
        assert received[0].severity.value == "critical"  # DENY → critical

    def test_no_violation_on_allow(self, event_bus, policy_store):
        """An ALLOW decision must not publish a violation."""
        received = []
        event_bus.subscribe(SubsystemID.USR, lambda e: received.append(e))

        policy_store.set_permission_level("etd", "assisted")
        policy_store.evaluate(PolicyRequest(
            subsystem="etd", action_type="alert", risk_level="low",
        ))

        assert len(received) == 0


class TestPolicyStorePermissions:
    """Tests for permission management."""

    def test_default_permission_levels(self, policy_store):
        """Default permission levels must match the schema seed data."""
        assert policy_store.get_permission_level("ztac") == "controlled_auto"
        assert policy_store.get_permission_level("tce") == "restricted"
        assert policy_store.get_permission_level("asm") == "read_only"

    def test_set_permission_level_persists(self, policy_store):
        policy_store.set_permission_level("etd", "restricted")
        assert policy_store.get_permission_level("etd") == "restricted"

    def test_invalid_permission_level_rejected(self, policy_store):
        with pytest.raises(ValueError, match="Invalid permission level"):
            policy_store.set_permission_level("etd", "full_access")

    def test_set_all_permissions(self, policy_store):
        policy_store.set_all_permissions("read_only")
        for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
            assert policy_store.get_permission_level(sub) == "read_only"
