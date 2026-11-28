"""Phase 4 — NDI deepening tests.

Covers:
- Connection observation persistence
- Suspicious port detection (C2 ports)
- NetworkX topology graph updates
- Finding emission publishes event to bus
- NDI does not write to ndi_enforcement_records autonomously (safety)
- DNS observation table exists even if DNS collection not yet implemented
"""

from __future__ import annotations

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID
from udl.subsystems.ndi.engine import ConnectionObservation, NetworkFinding


class TestNdiConnectionObservation:

    def test_connection_persisted(self, ndi):
        obs = ConnectionObservation(
            local_addr="127.0.0.1",
            local_port=12345,
            remote_addr="10.0.0.5",
            remote_port=443,
            status="ESTABLISHED",
            pid=1234,
            process_name="chrome.exe",
        )
        ndi._persist_connection(obs)
        rows = ndi.conn.execute(
            "SELECT * FROM ndi_connections WHERE obs_id=?", (obs.obs_id,)
        ).fetchall()
        assert len(rows) == 1
        assert rows[0]["remote_addr"] == "10.0.0.5"

    def test_duplicate_connection_not_persisted_twice(self, ndi):
        obs = ConnectionObservation(
            local_addr="127.0.0.1", local_port=9999,
            remote_addr="10.0.0.6", remote_port=80,
        )
        ndi._persist_connection(obs)
        ndi._persist_connection(obs)  # same key — should be deduplicated
        rows = ndi.conn.execute(
            "SELECT COUNT(*) as c FROM ndi_connections "
            "WHERE local_port=9999 AND remote_port=80"
        ).fetchone()
        assert rows["c"] == 1

    def test_topology_returns_dict_with_connections(self, ndi):
        obs = ConnectionObservation(
            remote_addr="1.2.3.4", remote_port=8080,
        )
        ndi._persist_connection(obs)
        topo = ndi.get_topology()
        assert "connections" in topo
        assert isinstance(topo["connections"], list)


class TestNdiSuspiciousPortDetection:

    def test_c2_port_4444_emits_finding(self, ndi, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.NDI, lambda e: received.append(e))

        obs = ConnectionObservation(
            remote_addr="1.2.3.4",
            remote_port=4444,
            process_name="malicious.exe",
        )
        ndi._analyze_connection(obs)

        findings = ndi.get_findings()
        assert any(f.get("remote_port") == 4444 for f in findings)
        assert any(e.event_type == EventType.NETWORK_FINDING for e in received)

    def test_c2_port_1337_emits_finding(self, ndi):
        obs = ConnectionObservation(remote_addr="5.5.5.5", remote_port=1337)
        ndi._analyze_connection(obs)
        findings = ndi.get_findings()
        assert any(f.get("remote_port") == 1337 for f in findings)

    def test_normal_port_443_no_finding(self, ndi):
        obs = ConnectionObservation(remote_addr="8.8.8.8", remote_port=443)
        findings_before = len(ndi.get_findings())
        ndi._analyze_connection(obs)
        findings_after = len(ndi.get_findings())
        assert findings_after == findings_before

    def test_finding_severity_is_high_for_suspicious_port(self, ndi):
        obs = ConnectionObservation(remote_addr="6.6.6.6", remote_port=31337)
        ndi._analyze_connection(obs)
        findings = ndi.get_findings()
        relevant = [f for f in findings if f.get("remote_port") == 31337]
        assert len(relevant) >= 1
        assert relevant[0]["severity"] == "high"


class TestNdiNetworkXGraph:
    """Relationship graph is updated when observations are processed."""

    def test_graph_updated_on_connection(self, ndi):
        if ndi._graph is None:
            pytest.skip("NetworkX not available")
        nodes_before = ndi._graph.number_of_nodes()
        obs = ConnectionObservation(
            local_addr="192.168.1.1", local_port=55000,
            remote_addr="10.10.10.1", remote_port=443,
        )
        ndi._update_graph([obs])
        assert ndi._graph.number_of_nodes() > nodes_before

    def test_topology_includes_graph_node_count(self, ndi):
        topo = ndi.get_topology()
        assert "graph_nodes" in topo
        assert isinstance(topo["graph_nodes"], int)


class TestNdiSafetyInvariants:
    """NDI must not write enforcement records autonomously (read-only by default)."""

    def test_enforcement_records_not_written_by_analysis(self, ndi):
        """Analyzing suspicious connections must not populate ndi_enforcement_records."""
        obs = ConnectionObservation(remote_addr="9.9.9.9", remote_port=4444)
        ndi._analyze_connection(obs)

        rows = ndi.conn.execute(
            "SELECT COUNT(*) as c FROM ndi_enforcement_records"
        ).fetchone()
        assert rows["c"] == 0, (
            "NDI must not write enforcement records without explicit policy authorization"
        )


class TestNdiDnsObservation:
    """Phase 6 — DNS observation capability (M-SUB-07)."""

    def test_dns_resolution_persists_connection(self, ndi):
        """collect_dns should persist DNS resolution results to ndi_connections."""
        results = ndi.collect_dns(["localhost"])
        assert len(results) >= 1
        # Check that DNS resolution was persisted
        dns_rows = ndi.conn.execute(
            "SELECT COUNT(*) as c FROM ndi_connections WHERE protocol='dns'"
        ).fetchone()
        assert dns_rows["c"] >= 1

    def test_dns_failed_resolution_handled(self, ndi):
        """Failed DNS resolution should not crash — returns error in result."""
        results = ndi.collect_dns(["this-domain-definitely-does-not-exist.invalid"])
        assert len(results) == 1
        assert results[0].get("error") == "resolution_failed"

    def test_dns_empty_hostname_list_returns_empty(self, ndi):
        """Empty hostname list returns empty results."""
        results = ndi.collect_dns([])
        assert results == []
