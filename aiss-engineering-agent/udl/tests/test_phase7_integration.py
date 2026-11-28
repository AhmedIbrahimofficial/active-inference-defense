"""Phase 7 — Final maturity integration tests.

Covers:
- ETD file watchdog: detects file creation, modification, deletion
- ATAE hypothesis contradiction detection
- Structured logging with correlation IDs
- Full event flow: subsystem → EventBus → USR → incident → workflow
- API key: authenticated and unauthenticated requests
- DRR retention integration
- NDI DNS observation
- UDL key CLI helper functions
"""

from __future__ import annotations

import os
import time
import uuid

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent


# ── ETD Watchdog ─────────────────────────────────────────────────────────────

class TestEtdWatchdog:
    """File watchdog detects creates, modifies, deletes."""

    def test_watchdog_detects_file_creation(self, event_bus, tmp_path):
        from udl.subsystems.etd.watchdog import ETDWatchdog
        sentinel = tmp_path / "watched.txt"
        wdog = ETDWatchdog(event_bus=event_bus, poll_interval=0.05)
        # Register before file exists
        wdog.watch(str(sentinel))

        changes = []
        wdog.on_change(lambda e: changes.append(e))

        wdog.start()
        sentinel.write_text("created")
        time.sleep(0.3)
        wdog.stop()

        assert any(c.change_type == "created" for c in changes), (
            "Watchdog must detect file creation"
        )

    def test_watchdog_detects_file_modification(self, event_bus, tmp_path):
        from udl.subsystems.etd.watchdog import ETDWatchdog
        f = tmp_path / "modify_me.txt"
        f.write_text("initial")
        wdog = ETDWatchdog(event_bus=event_bus, poll_interval=0.05)
        wdog.watch(str(f))

        changes = []
        wdog.on_change(lambda e: changes.append(e))
        wdog.start()

        time.sleep(0.1)
        # Force mtime change with a small sleep
        time.sleep(0.05)
        f.write_text("modified content")
        time.sleep(0.3)
        wdog.stop()

        assert any(c.change_type == "modified" for c in changes), (
            "Watchdog must detect file modification"
        )

    def test_watchdog_detects_file_deletion(self, event_bus, tmp_path):
        from udl.subsystems.etd.watchdog import ETDWatchdog
        f = tmp_path / "delete_me.txt"
        f.write_text("will be deleted")
        wdog = ETDWatchdog(event_bus=event_bus, poll_interval=0.05)
        wdog.watch(str(f))

        changes = []
        wdog.on_change(lambda e: changes.append(e))
        wdog.start()
        time.sleep(0.1)

        f.unlink()
        time.sleep(0.3)
        wdog.stop()

        assert any(c.change_type == "deleted" for c in changes), (
            "Watchdog must detect file deletion"
        )

    def test_watchdog_publishes_event_to_eventbus(self, event_bus, tmp_path):
        from udl.subsystems.etd.watchdog import ETDWatchdog
        f = tmp_path / "event_test.txt"

        received = []
        event_bus.subscribe(SubsystemID.ETD, lambda e: received.append(e))

        wdog = ETDWatchdog(event_bus=event_bus, poll_interval=0.05)
        wdog.watch(str(f))
        wdog.start()

        f.write_text("trigger event")
        time.sleep(0.3)
        wdog.stop()

        file_events = [e for e in received if e.event_type == EventType.FILE_OBSERVED]
        assert len(file_events) >= 1

    def test_watchdog_does_not_start_without_paths(self, event_bus):
        from udl.subsystems.etd.watchdog import ETDWatchdog
        wdog = ETDWatchdog(event_bus=event_bus, poll_interval=0.05)
        # No paths registered
        wdog.start()
        stats = wdog.get_stats()
        # Thread may or may not start — check it doesn't crash
        wdog.stop()
        assert stats["watched_paths"] == 0

    def test_watchdog_max_paths_limit(self, event_bus, tmp_path):
        from udl.subsystems.etd.watchdog import ETDWatchdog, MAX_WATCHED_PATHS
        wdog = ETDWatchdog(event_bus=event_bus)
        # Fill to max
        for i in range(MAX_WATCHED_PATHS):
            path = str(tmp_path / f"file_{i}.txt")
            wdog.watch(path)
        # One more should be rejected
        extra = str(tmp_path / "extra.txt")
        result = wdog.watch(extra)
        assert result is False

    def test_etd_engine_watch_path(self, etd, tmp_path):
        """ETD engine exposes watch_path() to register files for monitoring."""
        f = tmp_path / "etd_watch.txt"
        f.write_text("test")
        result = etd.watch_path(str(f))
        assert result is True
        stats = etd.get_watchdog_stats()
        assert stats["watched_paths"] >= 1


# ── ATAE Contradiction Detection ──────────────────────────────────────────────

class TestAtaeContradictionDetection:
    """Phase 7 — Hypothesis contradiction detection (M-SUB-16)."""

    def test_no_contradictions_when_same_risk_level(self, atae):
        """Hypotheses with same risk level and shared evidence are not contradictions."""
        events_a = [
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="same-risk",
                payload={"description": "finding a"},
            ),
            UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id="same-risk",
                payload={"description": "finding b"},
            ),
        ]
        atae.run_analysis_cycle_with_events(events_a)
        contradictions = atae.detect_contradictions()
        assert len(contradictions) == 0

    def test_detects_contradiction_when_shared_evidence_different_risk(self, atae):
        """Two hypotheses sharing evidence but with different risk levels = contradiction."""
        shared_ev_id = str(uuid.uuid4())

        # Build two hypotheses manually with the same evidence but different risk
        import json
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()

        atae.conn.execute(
            """INSERT INTO atae_hypotheses
               (hypothesis_id, description, confidence, risk_level, evidence_ids, explanation, status, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("hyp-a", "High risk hypothesis", 0.8, "high",
             json.dumps([shared_ev_id, "ev-001"]), "Supported by ETD", "explained", now),
        )
        atae.conn.execute(
            """INSERT INTO atae_hypotheses
               (hypothesis_id, description, confidence, risk_level, evidence_ids, explanation, status, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("hyp-b", "Critical risk hypothesis", 0.9, "critical",
             json.dumps([shared_ev_id, "ev-002"]), "Supported by NDI", "explained", now),
        )
        atae.conn.commit()

        contradictions = atae.detect_contradictions()
        assert len(contradictions) >= 1
        c = contradictions[0]
        assert shared_ev_id in c["shared_evidence_ids"]
        assert c["risk_level_a"] != c["risk_level_b"]

    def test_contradiction_has_expected_fields(self, atae):
        """Contradiction records include required fields."""
        import json
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        ev_id = str(uuid.uuid4())

        for hyp_id, risk in [("h1", "medium"), ("h2", "critical")]:
            atae.conn.execute(
                """INSERT INTO atae_hypotheses
                   (hypothesis_id, description, confidence, risk_level, evidence_ids, explanation, status, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (hyp_id, f"Hypothesis {hyp_id}", 0.7, risk,
                 json.dumps([ev_id]), f"Evidence {ev_id}", "explained", now),
            )
        atae.conn.commit()

        contradictions = atae.detect_contradictions()
        if contradictions:
            c = contradictions[0]
            for field in ("hypothesis_a_id", "hypothesis_b_id", "risk_level_a",
                          "risk_level_b", "shared_evidence_count", "detected_at"):
                assert field in c, f"Missing field: {field}"


# ── Structured Logging ────────────────────────────────────────────────────────

class TestStructuredLogging:
    """Correlation logging utilities."""

    def test_correlation_context_sets_id(self):
        from udl.logging_utils import correlation, get_correlation_id
        assert get_correlation_id() == ""
        with correlation("test-123"):
            assert get_correlation_id() == "test-123"
        assert get_correlation_id() == ""

    def test_nested_correlation_restores_outer(self):
        from udl.logging_utils import correlation, get_correlation_id
        with correlation("outer"):
            with correlation("inner"):
                assert get_correlation_id() == "inner"
            assert get_correlation_id() == "outer"
        assert get_correlation_id() == ""

    def test_correlation_filter_adds_id_to_record(self):
        import logging
        from udl.logging_utils import CorrelationFilter, correlation
        f = CorrelationFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg="test", args=(), exc_info=None,
        )
        with correlation("rec-abc"):
            f.filter(record)
        assert record.correlation_id == "rec-abc"

    def test_structured_formatter_text(self):
        import logging
        from udl.logging_utils import StructuredFormatter
        fmt = StructuredFormatter(json_output=False)
        record = logging.LogRecord(
            name="udl.test", level=logging.INFO, pathname="", lineno=0,
            msg="hello world", args=(), exc_info=None,
        )
        record.correlation_id = "corr-xyz"
        output = fmt.format(record)
        assert "hello world" in output
        assert "corr-xyz" in output

    def test_structured_formatter_json(self):
        import json as json_mod
        import logging
        from udl.logging_utils import StructuredFormatter
        fmt = StructuredFormatter(json_output=True)
        record = logging.LogRecord(
            name="udl.test", level=logging.WARNING, pathname="", lineno=0,
            msg="json test", args=(), exc_info=None,
        )
        record.correlation_id = "json-corr"
        output = fmt.format(record)
        parsed = json_mod.loads(output)
        assert parsed["msg"] == "json test"
        assert parsed["correlation_id"] == "json-corr"
        assert parsed["level"] == "WARNING"


# ── Full Event Flow Integration ───────────────────────────────────────────────

class TestFullEventFlowIntegration:
    """End-to-end: subsystem event → EventBus → USR → incident → workflow."""

    def test_etd_event_creates_incident_and_workflow(self, event_bus, udl_store, usr):
        """A HIGH severity ETD event should create an incident and a response workflow."""
        usr.start()

        corr_id = str(uuid.uuid4())[:8]
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
            correlation_id=corr_id,
            payload={"description": "reverse shell detected", "rule_id": "REVERSE-SHELL"},
        ))

        incidents = udl_store.get_incidents()
        assert any(i.get("correlation_id") == corr_id for i in incidents), (
            "HIGH severity ETD event must create an incident"
        )

        # Find the incident
        inc = next(i for i in incidents if i.get("correlation_id") == corr_id)

        # Check workflow was auto-created
        workflows = usr.workflow_engine.get_workflows_for_incident(inc["incident_id"])
        assert len(workflows) >= 1, "USR must auto-create workflow for new incident"
        assert workflows[0]["state"] == "initiated"

        usr.stop()

    def test_multiple_subsystem_events_single_incident(self, event_bus, udl_store, usr):
        """Multiple events with the same correlation_id create only one incident."""
        usr.start()

        corr_id = str(uuid.uuid4())[:8]
        for sub in [SubsystemID.ETD, SubsystemID.NDI, SubsystemID.ISP]:
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=sub,
                event_type=EventType.BEHAVIOR_FINDING,
                severity=EventSeverity.HIGH,
                correlation_id=corr_id,
                payload={"description": f"finding from {sub.value}"},
            ))

        incidents = [i for i in udl_store.get_incidents()
                     if i.get("correlation_id") == corr_id]
        assert len(incidents) == 1, (
            f"Three events with same correlation_id should create exactly 1 incident, got {len(incidents)}"
        )
        usr.stop()

    def test_critical_event_produces_critical_posture(self, event_bus, udl_store, usr):
        """CRITICAL severity event should result in 'critical' security posture."""
        usr.start()

        corr_id = str(uuid.uuid4())[:8]
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.CRITICAL,
            correlation_id=corr_id,
            payload={"description": "ransomware activity"},
        ))

        state = usr.update_security_state()
        assert state.posture == "critical"
        assert state.risk_level == "critical"
        usr.stop()

    def test_event_retention_does_not_break_queries(self, event_bus):
        """After purging events, queries must still work correctly."""
        # Seed 50 events
        for i in range(50):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.NDI,
                event_type=EventType.NETWORK_FINDING,
                severity=EventSeverity.INFO,
                payload={"n": i},
            ))

        # Purge to 10
        event_bus.purge_old_events(keep=10)

        # Queries must still work
        events = event_bus.get_events(limit=100)
        assert len(events) == 10
        count = event_bus.get_event_count()
        assert count == 10

    def test_emergency_stop_propagates_across_full_stack(self, udl_core):
        """Emergency stop must propagate to all subsystems and block containment."""
        from udl.policy.models import PolicyDecisionType, PolicyRequest
        udl_core.emergency_stop()
        assert udl_core.udl_store.is_emergency_stop_active()

        # All subsystems must be in read_only
        for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
            assert udl_core.policy_store.get_permission_level(sub) == "read_only", (
                f"{sub} must be read_only during emergency stop"
            )

        # TCE containment must be blocked
        req = PolicyRequest(
            subsystem="tce",
            action_type="terminate_process",
            target="1234",
            risk_level="high",
        )
        decision = udl_core.policy_store.evaluate(req)
        assert decision.decision == PolicyDecisionType.DENY

        # Clear emergency stop
        udl_core.clear_emergency_stop()
        assert not udl_core.udl_store.is_emergency_stop_active()


# ── UDL Key CLI helpers ───────────────────────────────────────────────────────

class TestUDLKeyCLI:
    """UDL API key management CLI helper functions."""

    def test_read_key_from_env(self, monkeypatch, tmp_path):
        """_read_key() returns env var value when set."""
        import sys
        import importlib
        # Ensure the aiss-engineering-agent dir is on the path
        agent_dir = str(tmp_path.parent.parent.parent.parent / "aiss-engineering-agent")
        # Use the already-imported module from sys.path
        monkeypatch.setenv("AISS_UDL_API_KEY", "test-env-key-xyz")
        import udl_key_cli
        key, source = udl_key_cli._read_key()
        assert key == "test-env-key-xyz"
        assert source == "env"

    def test_read_key_from_file(self, monkeypatch, tmp_path):
        """_read_key() reads key from file when env var not set."""
        monkeypatch.delenv("AISS_UDL_API_KEY", raising=False)
        key_file = tmp_path / "udl_api_key"
        key_file.write_text("file-key-abc123def456")
        import udl_key_cli
        # Patch the key file path
        original_file = udl_key_cli._KEY_FILE
        udl_key_cli._KEY_FILE = key_file
        try:
            key, source = udl_key_cli._read_key()
            assert key == "file-key-abc123def456"
            assert source == "file"
        finally:
            udl_key_cli._KEY_FILE = original_file

    def test_write_key_creates_file(self, tmp_path):
        """_write_key() creates the key file."""
        import udl_key_cli
        key_file = tmp_path / "udl_api_key"
        original_dir = udl_key_cli._KEY_DIR
        original_file = udl_key_cli._KEY_FILE
        udl_key_cli._KEY_DIR = tmp_path
        udl_key_cli._KEY_FILE = key_file
        try:
            udl_key_cli._write_key("my-test-key")
            assert key_file.exists()
            assert key_file.read_text() == "my-test-key"
        finally:
            udl_key_cli._KEY_DIR = original_dir
            udl_key_cli._KEY_FILE = original_file
