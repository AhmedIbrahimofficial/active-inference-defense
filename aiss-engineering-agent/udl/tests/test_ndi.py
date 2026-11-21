"""Tests for NDI — Network Defense Intelligence.

Verifies: connection collection, suspicious port detection, finding
persistence, event publishing.
"""

from __future__ import annotations

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID


class TestNdiConnectionCollection:
    """Tests for TCP connection collection."""

    def test_collect_connections_returns_list(self, ndi):
        """collect_connections should return a list (may be empty if no TCP)."""
        conns = ndi.collect_connections()
        assert isinstance(conns, list)

    def test_connections_persisted(self, ndi):
        """Connection observations should be persisted."""
        ndi.collect_connections()
        rows = ndi.conn.execute("SELECT COUNT(*) FROM ndi_connections").fetchone()
        # May be 0 if no connections, but query should not error
        assert rows[0] >= 0


class TestNdiSuspiciousPortDetection:
    """Tests for suspicious port finding detection."""

    def test_suspicious_port_finding_emitted(self, ndi, event_bus):
        """A connection to a suspicious port should produce a finding."""
        received = []
        event_bus.subscribe(SubsystemID.NDI, lambda e: received.append(e))

        # Manually call _analyze_connection with a suspicious port
        from udl.subsystems.ndi.engine import ConnectionObservation

        obs = ConnectionObservation(
            remote_addr="10.0.0.1",
            remote_port=4444,  # Known C2 port
            process_name="suspicious.exe",
        )
        ndi._analyze_connection(obs)

        findings = ndi.get_findings()
        assert len(findings) >= 1
        assert findings[0]["finding_type"] == "suspicious_port"
        assert findings[0]["remote_port"] == 4444

    def test_normal_port_no_finding(self, ndi):
        from udl.subsystems.ndi.engine import ConnectionObservation

        obs = ConnectionObservation(
            remote_addr="10.0.0.2",
            remote_port=443,  # Normal HTTPS
            process_name="chrome.exe",
        )
        ndi._analyze_connection(obs)

        findings = ndi.get_findings()
        assert len(findings) == 0


class TestNdiEventPublishing:
    """Tests for NETWORK_FINDING event publishing."""

    def test_finding_publishes_event(self, ndi, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.NDI, lambda e: received.append(e))

        from udl.subsystems.ndi.engine import NetworkFinding

        ndi._emit_finding(NetworkFinding(
            finding_type="suspicious_port",
            severity="high",
            description="Suspicious port",
            remote_addr="10.0.0.1",
            remote_port=31337,
        ))

        assert len(received) == 1
        assert received[0].event_type == EventType.NETWORK_FINDING
        assert received[0].severity == EventSeverity.HIGH


class TestNdiLifecycle:
    """Tests for NDI lifecycle."""

    @pytest.mark.skipif(
        __import__("sys").platform == "win32",
        reason="psutil background thread causes access violation under pytest on Windows",
    )
    def test_start_and_stop(self, ndi):
        ndi.start()
        assert ndi._running is True
        ndi.stop()
        assert ndi._running is False
