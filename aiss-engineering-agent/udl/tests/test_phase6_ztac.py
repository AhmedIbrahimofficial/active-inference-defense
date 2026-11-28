"""Phase 6 — ZTAC context-aware rule engine tests.

Covers:
- ZTACRuleEngine: add rules, evaluate by identity/process/parent
- Rule priority ordering (lower number = higher priority)
- Rule actions: allow and deny
- Rules override PolicyStore evaluation
- Disable rules
- Wildcard matching for process names
- API endpoints for rule management
"""

from __future__ import annotations

import pytest

from udl.subsystems.ztac.policy_rules import ZTACRuleEngine


class TestZtacRuleEngineBasic:
    """Basic rule engine operations."""

    def test_add_and_evaluate_identity_deny(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="identity",
            rule_action="deny",
            match_value="mallory",
            resource_path="/etc/passwd",
            description="Block mallory from passwd",
        )
        result = engine.evaluate(
            resource_path="/etc/passwd",
            identity="mallory",
            process_name="cat",
        )
        assert result == "deny"
        engine.close()

    def test_add_and_evaluate_identity_allow(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="identity",
            rule_action="allow",
            match_value="alice",
            resource_path="/safe/resource",
        )
        result = engine.evaluate(
            resource_path="/safe/resource",
            identity="alice",
            process_name="reader",
        )
        assert result == "allow"
        engine.close()

    def test_no_matching_rule_returns_none(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="identity",
            rule_action="deny",
            match_value="mallory",
            resource_path="/etc/passwd",
        )
        result = engine.evaluate(
            resource_path="/etc/passwd",
            identity="bob",  # not mallory
            process_name="cat",
        )
        assert result is None  # no match → defer to PolicyStore
        engine.close()

    def test_wildcard_resource_rule_matches_all(self, db_path):
        """Rules with empty resource_path apply to all resources."""
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="process",
            rule_action="deny",
            match_value="nc*",  # wildcard: matches nc, ncat, netcat
            resource_path="",   # applies to all resources
        )
        result = engine.evaluate(
            resource_path="/any/resource",
            identity="bob",
            process_name="ncat",
        )
        assert result == "deny"
        engine.close()

    def test_invalid_rule_type_rejected(self, db_path):
        engine = ZTACRuleEngine(db_path)
        with pytest.raises(ValueError, match="Invalid rule_type"):
            engine.add_rule(rule_type="invalid", rule_action="deny", match_value="x")
        engine.close()

    def test_invalid_rule_action_rejected(self, db_path):
        engine = ZTACRuleEngine(db_path)
        with pytest.raises(ValueError, match="Invalid rule_action"):
            engine.add_rule(rule_type="identity", rule_action="maybe", match_value="x")
        engine.close()


class TestZtacRuleEnginePriority:
    """Priority ordering: lower number = higher priority."""

    def test_higher_priority_rule_wins(self, db_path):
        engine = ZTACRuleEngine(db_path)
        # Lower priority number = evaluated first
        engine.add_rule(
            rule_type="identity", rule_action="deny", match_value="bob",
            resource_path="/secret", priority=10,
        )
        engine.add_rule(
            rule_type="identity", rule_action="allow", match_value="bob",
            resource_path="/secret", priority=50,
        )
        result = engine.evaluate(
            resource_path="/secret", identity="bob",
        )
        assert result == "deny"  # priority 10 wins
        engine.close()

    def test_resource_specific_before_wildcard(self, db_path):
        """Resource-specific rules should be evaluated alongside wildcard rules
        by priority order."""
        engine = ZTACRuleEngine(db_path)
        # Wildcard rule: allow bob everywhere (priority 50)
        engine.add_rule(
            rule_type="identity", rule_action="allow", match_value="bob",
            resource_path="", priority=50,
        )
        # Specific rule: deny bob on /secret (priority 10)
        engine.add_rule(
            rule_type="identity", rule_action="deny", match_value="bob",
            resource_path="/secret", priority=10,
        )
        result = engine.evaluate(
            resource_path="/secret", identity="bob",
        )
        assert result == "deny"  # specific rule has higher priority
        engine.close()


class TestZtacRuleEngineProcess:
    """Process-name-based rules."""

    def test_process_name_exact_match(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="process", rule_action="deny",
            match_value="nc", resource_path="/",
        )
        result = engine.evaluate(
            resource_path="/", process_name="nc",
        )
        assert result == "deny"
        engine.close()

    def test_process_name_wildcard_prefix(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="process", rule_action="deny",
            match_value="curl*", resource_path="/",
        )
        # Should match curl, curl.exe
        assert engine.evaluate(resource_path="/", process_name="curl") == "deny"
        assert engine.evaluate(resource_path="/", process_name="curl.exe") == "deny"
        # Should NOT match wget
        assert engine.evaluate(resource_path="/", process_name="wget") is None
        engine.close()

    def test_process_name_case_insensitive(self, db_path):
        engine = ZTACRuleEngine(db_path)
        engine.add_rule(
            rule_type="process", rule_action="deny",
            match_value="NC", resource_path="/",
        )
        result = engine.evaluate(resource_path="/", process_name="nc")
        assert result == "deny"
        engine.close()


class TestZtacRuleEngineDisable:
    """Disabling rules."""

    def test_disabled_rule_not_evaluated(self, db_path):
        engine = ZTACRuleEngine(db_path)
        rule_id = engine.add_rule(
            rule_type="identity", rule_action="deny", match_value="bob",
            resource_path="/test",
        )
        engine.disable_rule(rule_id)
        result = engine.evaluate(
            resource_path="/test", identity="bob",
        )
        assert result is None  # disabled rule doesn't match
        engine.close()


class TestZtacRuleEngineIntegration:
    """ZTAC engine integration with rule engine."""

    def test_ztac_evaluate_uses_rule_engine_deny(self, ztac):
        """ZTAC.evaluate() should deny access when a rule engine rule says deny."""
        ztac.register_resource("/protected/secret.txt", sensitivity="internal")
        ztac.rule_engine.add_rule(
            rule_type="identity", rule_action="deny", match_value="attacker",
            resource_path="/protected/secret.txt",
        )
        from udl.subsystems.ztac.engine import AccessRequest
        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            subject_identity="attacker",
            resource_path="/protected/secret.txt",
            access_type="read",
        ))
        assert result["allowed"] is False
        assert "rule denied" in result["reason"].lower()

    def test_ztac_evaluate_uses_rule_engine_allow(self, ztac):
        """ZTAC.evaluate() should allow access when a rule engine rule says allow."""
        ztac.register_resource("/protected/allowed.txt", sensitivity="internal")
        ztac.rule_engine.add_rule(
            rule_type="identity", rule_action="allow", match_value="trusted_user",
            resource_path="/protected/allowed.txt",
        )
        from udl.subsystems.ztac.engine import AccessRequest
        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            subject_identity="trusted_user",
            resource_path="/protected/allowed.txt",
            access_type="read",
        ))
        assert result["allowed"] is True
        assert "rule" in result["reason"].lower()

    def test_ztac_evaluate_falls_through_to_policy_when_no_rule(self, ztac):
        """When no rule matches, ZTAC should defer to PolicyStore."""
        ztac.register_resource("/protected/policy.txt", sensitivity="internal")
        from udl.subsystems.ztac.engine import AccessRequest
        result = ztac.evaluate(AccessRequest(
            subject_pid=0,
            subject_identity="unknown_user",
            resource_path="/protected/policy.txt",
            access_type="read",
        ))
        # Should fall through to PolicyStore (controlled_auto for ZTAC → allow low risk)
        assert result["allowed"] is True
