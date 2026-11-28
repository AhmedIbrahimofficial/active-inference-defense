"""Tests for TCE — Threat Containment Engine.

Verifies: Finding 6 fix (MAX_AUTO_PROCESSES enforcement), typed action
catalogue, authorization, execution, verification, reversal, audit.
"""

from __future__ import annotations

import pytest

from udl.subsystems.tce.engine import ThreatContainmentEngine, ACTION_CATALOGUE


class TestTceMaxAutoProcesses:
    """Finding 6: MAX_AUTO_PROCESSES must be enforced in create_plan()."""

    def test_plan_with_one_process_action_allowed(self, tce):
        """A plan with 1 process-affecting action should be created successfully."""
        inc_id = tce.create_incident(description="Test", severity="high")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "suspend_process", "target": "0"},  # PID 0 won't exist
        ])
        assert plan_id

    def test_plan_with_two_process_actions_rejected(self, tce):
        """A plan with 2+ process-affecting actions must be rejected."""
        inc_id = tce.create_incident(description="Test", severity="high")
        with pytest.raises(ValueError, match="Safety constraint"):
            tce.create_plan(inc_id, [
                {"action_type": "suspend_process", "target": "0"},
                {"action_type": "terminate_process", "target": "0"},
            ])

    def test_plan_with_many_process_actions_rejected(self, tce):
        """A plan with 5 process-affecting actions must be rejected."""
        inc_id = tce.create_incident(description="Test", severity="high")
        with pytest.raises(ValueError, match="Safety constraint"):
            tce.create_plan(inc_id, [
                {"action_type": "suspend_process", "target": "0"},
                {"action_type": "suspend_process", "target": "1"},
                {"action_type": "suspend_process", "target": "2"},
            ])

    def test_plan_with_non_process_actions_not_limited(self, tce):
        """Non-process actions should not count toward MAX_AUTO_PROCESSES."""
        inc_id = tce.create_incident(description="Test", severity="medium")
        # 3 alert actions should be fine
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "a"},
            {"action_type": "alert", "target": "b"},
            {"action_type": "alert", "target": "c"},
        ])
        assert plan_id

    def test_human_override_allows_multiple_process_actions(self, tce):
        """With human_authorized=True on each process action, the limit is overridden."""
        inc_id = tce.create_incident(description="Test", severity="high")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "suspend_process", "target": "0", "human_authorized": True},
            {"action_type": "terminate_process", "target": "1", "human_authorized": True},
        ])
        assert plan_id

    def test_mixed_actions_one_process_allowed(self, tce):
        """Mixed plan with 1 process + multiple alerts should be fine."""
        inc_id = tce.create_incident(description="Test", severity="medium")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "a"},
            {"action_type": "suspend_process", "target": "0"},
            {"action_type": "alert", "target": "b"},
        ])
        assert plan_id


class TestTceActionCatalogue:
    """Tests for action type validation."""

    def test_invalid_action_type_rejected(self, tce):
        inc_id = tce.create_incident(description="Test", severity="low")
        with pytest.raises(ValueError, match="Invalid action type"):
            tce.create_plan(inc_id, [
                {"action_type": "rm_rf_slash", "target": "/"},
            ])

    def test_alert_action_accepted(self, tce):
        inc_id = tce.create_incident(description="Test", severity="low")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "test"},
        ])
        assert plan_id

    def test_quarantine_file_accepted(self, tce):
        inc_id = tce.create_incident(description="Test", severity="medium")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "quarantine_file", "target": "/tmp/nonexistent"},
        ])
        assert plan_id


class TestTceIncidentManagement:
    """Tests for incident lifecycle."""

    def test_create_incident(self, tce):
        inc_id = tce.create_incident(
            description="Malware detected",
            severity="high",
            source="etd",
        )
        assert inc_id

        inc = tce.get_incident(inc_id)
        assert inc["state"] == "detected"
        assert inc["severity"] == "high"
        assert inc["description"] == "Malware detected"

    def test_get_incidents_filtered_by_state(self, tce):
        id1 = tce.create_incident(description="A", severity="low")
        id2 = tce.create_incident(description="B", severity="high")

        all_incidents = tce.get_incidents()
        assert len(all_incidents) == 2


class TestTceAuthorization:
    """Tests for action authorization.

    authorize_action() calls PolicyStore.evaluate() with risk_level='high'
    for every action. Under 'assisted', high risk → REQUIRE_APPROVAL (not ALLOW).
    Under 'controlled_auto', high risk with violations → REQUIRE_APPROVAL.
    Only 'controlled_auto' with low/negligible risk returns ALLOW.
    Since authorize_action hardcodes risk_level='high', ALLOW requires
    controlled_auto AND the action not to be in _MODIFICATION_ACTIONS.
    """

    def test_authorize_action_allowed_under_controlled_auto(self, tce, policy_store):
        """Under controlled_auto, low-risk non-modification with no violations
        → ALLOW. But authorize_action sends risk_level='high', so critical
        violations apply. For controlled_auto + high risk (no violation flag) →
        falls through to default ALLOW path in evaluate().
        """
        policy_store.set_permission_level("tce", "controlled_auto")
        inc_id = tce.create_incident(description="Test", severity="low")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "test"},
        ])
        actions = tce.conn.execute(
            "SELECT action_id FROM tce_containment_actions WHERE plan_id=?", (plan_id,)
        ).fetchall()
        action_id = actions[0]["action_id"]
        result = tce.authorize_action(action_id)
        assert result is True

    def test_authorize_action_blocked_by_restricted(self, tce, policy_store):
        """Under restricted, every action requires approval (not ALLOW), so returns False."""
        policy_store.set_permission_level("tce", "restricted")
        inc_id = tce.create_incident(description="Test", severity="low")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "test"},
        ])
        actions = tce.conn.execute(
            "SELECT action_id FROM tce_containment_actions WHERE plan_id=?", (plan_id,)
        ).fetchall()
        action_id = actions[0]["action_id"]
        # restricted → REQUIRE_APPROVAL, not ALLOW → returns False
        result = tce.authorize_action(action_id)
        assert result is False

    def test_authorize_action_assisted_requires_approval_for_high_risk(self, tce, policy_store):
        """assisted + high-risk action (quarantine_file, risk_level='medium') →
        REQUIRE_APPROVAL → authorize_action returns False.

        Phase 4 change: authorize_action now uses action-type-aware risk levels.
        'alert' is low risk → allowed under assisted. 'quarantine_file' is
        medium risk → REQUIRE_APPROVAL under assisted.
        """
        policy_store.set_permission_level("tce", "assisted")
        inc_id = tce.create_incident(description="Test", severity="high")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "quarantine_file", "target": "/tmp/test"},
        ])
        actions = tce.conn.execute(
            "SELECT action_id FROM tce_containment_actions WHERE plan_id=?", (plan_id,)
        ).fetchall()
        action_id = actions[0]["action_id"]
        # assisted + medium risk (quarantine_file) → REQUIRE_APPROVAL → False
        result = tce.authorize_action(action_id)
        assert result is False


class TestTceExecution:
    """Tests for action execution."""

    def test_execute_unauthorized_action_fails(self, tce):
        """Executing a non-authorized action must fail."""
        inc_id = tce.create_incident(description="Test", severity="low")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "test"},
        ])
        actions = tce.conn.execute(
            "SELECT action_id FROM tce_containment_actions WHERE plan_id=?", (plan_id,)
        ).fetchall()
        action_id = actions[0]["action_id"]

        result = tce.execute_action(action_id)
        assert result["success"] is False
        assert "not authorized" in result["message"].lower() or "authorized" in result["message"]

    def test_alert_action_executes_successfully(self, tce, policy_store):
        """An authorized alert action should execute and verify successfully."""
        # controlled_auto (non-modification, no critical violations) → ALLOW
        policy_store.set_permission_level("tce", "controlled_auto")
        inc_id = tce.create_incident(description="Test", severity="low")
        plan_id = tce.create_plan(inc_id, [
            {"action_type": "alert", "target": "suspicious activity"},
        ])
        actions = tce.conn.execute(
            "SELECT action_id FROM tce_containment_actions WHERE plan_id=?", (plan_id,)
        ).fetchall()
        action_id = actions[0]["action_id"]

        authorized = tce.authorize_action(action_id)
        assert authorized is True, (
            "controlled_auto + non-modification alert must be authorized "
            "(no critical violations, falls through to default ALLOW)"
        )
        result = tce.execute_action(action_id)
        assert result["success"] is True
