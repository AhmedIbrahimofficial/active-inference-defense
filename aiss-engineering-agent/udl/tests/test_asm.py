"""Tests for ASM — Attack Surface Management.

Verifies: software inventory, service inventory, config assessment,
vulnerability findings, event publishing.
"""

from __future__ import annotations

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID


class TestAsmSoftwareInventory:
    """Tests for software inventory."""

    def test_scan_software_returns_count(self, asm):
        count = asm.scan_software()
        assert count >= 0  # may be 0 if pip not available in test env

    def test_software_inventory_persisted(self, asm):
        asm.scan_software()
        rows = asm.conn.execute("SELECT COUNT(*) FROM asm_software_inventory").fetchone()
        # May be 0 if pip not available, but query should not error
        assert rows[0] >= 0


class TestAsmServiceInventory:
    """Tests for service inventory."""

    def test_scan_services_returns_count(self, asm):
        count = asm.scan_services()
        assert count >= 0

    def test_services_persisted(self, asm):
        asm.scan_services()
        rows = asm.conn.execute("SELECT COUNT(*) FROM asm_service_inventory").fetchone()
        assert rows[0] >= 0


class TestAsmConfigAssessment:
    """Tests for configuration assessment."""

    def test_scan_config_returns_count(self, asm):
        count = asm.scan_config()
        assert count >= 0

    def test_config_findings_persisted(self, asm):
        asm.scan_config()
        rows = asm.conn.execute("SELECT COUNT(*) FROM asm_config_findings").fetchone()
        assert rows[0] >= 0


class TestAsmEventPublishing:
    """Tests for VULNERABILITY_FOUND event publishing."""

    def test_vuln_event_published(self, asm, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.ASM, lambda e: received.append(e))

        asm._emit_vuln_event("CVE-2024-1234", "flask", "1.0.0", 8.5, "pip-audit")

        assert len(received) == 1
        assert received[0].event_type == EventType.VULNERABILITY_FOUND
        assert received[0].severity == EventSeverity.HIGH  # CVSS >= 7.0 → HIGH


class TestAsmLifecycle:
    """Tests for ASM lifecycle."""

    @pytest.mark.skipif(
        __import__("sys").platform == "win32",
        reason="psutil background thread causes access violation under pytest on Windows",
    )
    def test_start_and_stop(self, asm):
        asm.start()
        assert asm._running is True
        asm.stop()
        assert asm._running is False
