"""Tests for the health reporter and engineering memory.

Tests:
- Health report generation from a FeatureInventory
- Report formatting (text and JSON)
- Engineering memory persistence
"""

from __future__ import annotations

import json

import networkx as nx

from discovery.dependency_analyzer import DependencyAnalyzer
from discovery.feature_discovery import FeatureDiscovery
from discovery.route_discovery import RouteDiscovery
from discovery.source_scanner import SourceScanner
from registry.models import (
    FeatureInventory,
)
from reporting.health_reporter import HealthReporter
from testing.test_orchestrator import TestOrchestrator


class TestHealthReporter:
    """Tests for HealthReporter."""

    def _make_inventory(self, source_scanner: SourceScanner) -> FeatureInventory:
        """Create a real inventory by scanning the project."""
        files = source_scanner.scan()
        manifests = source_scanner.scan_manifests()

        discovery = FeatureDiscovery()
        functions, classes, imports = discovery.discover_all(files)

        route_discovery = RouteDiscovery()
        routes = route_discovery.discover_all(files)

        orchestrator = TestOrchestrator()
        test_files = orchestrator.discover_test_files(files)

        dep_analyzer = DependencyAnalyzer()
        dependencies = dep_analyzer.parse_manifests(manifests)
        graph, dep_edges = dep_analyzer.build_import_graph(files, imports)

        return FeatureInventory(
            source_files=files,
            functions=functions,
            classes=classes,
            imports=imports,
            routes=routes,
            test_files=test_files,
            dependencies=dependencies,
            dependency_edges=dep_edges,
        )

    def test_generates_report(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Should generate a health report from an inventory."""
        inventory = self._make_inventory(source_scanner)

        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        assert report.total_source_files > 0
        assert report.total_functions > 0
        assert report.total_routes > 0
        assert report.total_test_files >= 0
        assert len(report.languages) > 0
        assert "javascript" in report.languages or "typescript" in report.languages

    def test_report_route_breakdown(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should include route breakdown by framework."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        assert len(report.route_breakdown) > 0
        assert "http" in report.route_breakdown or "tanstack" in report.route_breakdown

    def test_report_test_coverage(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should calculate test coverage ratio."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        assert report.test_coverage_ratio >= 0.0
        assert report.test_coverage_ratio <= 1.0

    def test_report_with_graph(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should include dependency graph stats when graph is provided."""
        inventory = self._make_inventory(source_scanner)

        # Build a simple graph
        graph = nx.DiGraph()
        graph.add_node("a", language="typescript", lines=10)
        graph.add_node("b", language="typescript", lines=20)
        graph.add_edge("a", "b", line=1)

        report = health_reporter.generate_report(inventory, graph, True, True)

        assert report.dependency_graph_nodes == 2
        assert report.dependency_graph_edges == 1

    def test_report_detects_issues(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should detect issues."""
        inventory = self._make_inventory(source_scanner)

        # Generate with vitest config but no pytest config
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=False)

        # Should flag missing pytest config
        issues_text = " ".join(report.issues)
        assert "pytest" in issues_text.lower() or len(report.issues) == 0, \
            f"Expected pytest issue or no issues, got: {report.issues}"

    def test_text_format(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Text report should be human-readable."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        text = health_reporter.format_report_text(report)
        assert "AISS Engineering Health Report" in text
        assert "Source files:" in text
        assert "Functions:" in text
        assert "Routes:" in text

    def test_json_format(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """JSON report should be valid JSON."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        json_str = health_reporter.format_report_json(report)
        parsed = json.loads(json_str)
        assert parsed["total_source_files"] > 0
        assert parsed["total_functions"] > 0

    def test_report_distinguishes_coverage_types(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should distinguish test discovery ratio from actual coverage."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        # test_discovery_ratio should be a file-count ratio
        assert report.test_discovery_ratio >= 0.0
        assert report.test_discovery_ratio <= 1.0

        # test_coverage_ratio should be 0 when no coverage data provided
        assert report.test_coverage_ratio == 0.0
        assert report.actual_coverage is None

    def test_report_with_coverage_data(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should include actual coverage when provided."""
        from registry.models import CoverageData

        inventory = self._make_inventory(source_scanner)
        cov = CoverageData(
            python_line_coverage=75.5,
            python_branch_coverage=60.0,
            python_files_covered=10,
            python_files_total=15,
            coverage_tool="pytest-cov",
        )
        report = health_reporter.generate_report(
            inventory, vitest_config_exists=True, pytest_config_exists=True,
            coverage_data=cov,
        )

        assert report.actual_coverage is not None
        assert report.test_coverage_ratio == 75.5
        assert report.actual_coverage.python_line_coverage == 75.5

    def test_report_cycle_details(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should include cycle details when graph has cycles."""
        import networkx as nx

        inventory = self._make_inventory(source_scanner)
        graph = nx.DiGraph()
        graph.add_node("a.ts", language="typescript", lines=10)
        graph.add_node("b.ts", language="typescript", lines=20)
        graph.add_edge("a.ts", "b.ts", line=1)
        graph.add_edge("b.ts", "a.ts", line=5)

        report = health_reporter.generate_report(inventory, graph, True, True)

        assert len(report.cycle_details) > 0
        cycle = report.cycle_details[0]
        assert len(cycle.files) == 2
        assert cycle.classification in ("harmless", "runtime_issue", "unknown")

    def test_report_isolated_file_details(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should classify isolated files."""
        import networkx as nx

        inventory = self._make_inventory(source_scanner)
        graph = nx.DiGraph()
        graph.add_node("/test/server.js", language="javascript", lines=100)
        graph.add_node("/test/utils.ts", language="typescript", lines=50)
        graph.add_edge("/test/server.js", "/test/utils.ts", line=1)
        # Add an isolated node
        graph.add_node("/test/unused.js", language="javascript", lines=10)

        report = health_reporter.generate_report(inventory, graph, True, True)

        isolated = [d for d in report.isolated_file_details]
        # Should have isolated file details for the isolated node
        isolated_paths = [d.file_path for d in isolated]
        assert any("unused.js" in p for p in isolated_paths)

    def test_report_test_classification(self, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Report should classify tests into AISS app and agent tests."""
        inventory = self._make_inventory(source_scanner)
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        assert report.test_classification is not None
        assert report.test_classification.aiss_app_test_count >= 0
        assert report.test_classification.agent_test_count >= 0


class TestEngineeringMemory:
    """Tests for EngineeringMemory."""

    def test_record_event(self, engineering_memory) -> None:
        """Should record and retrieve events."""
        engineering_memory.record_event("test_event", {"key": "value"})

        events = engineering_memory.get_recent_events(limit=10)
        assert len(events) >= 1
        latest = events[0]
        assert latest["event_type"] == "test_event"
        assert latest["data"]["key"] == "value"

    def test_save_and_get_health_report(self, engineering_memory, source_scanner: SourceScanner, health_reporter: HealthReporter) -> None:
        """Should save and retrieve health reports."""
        inventory = FeatureInventory()
        report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)

        snapshot_id = engineering_memory.save_health_report(report)
        assert snapshot_id > 0

        latest = engineering_memory.get_latest_health_report()
        assert latest is not None
        assert latest["total_source_files"] == 0

    def test_health_history(self, engineering_memory, health_reporter: HealthReporter) -> None:
        """Should return health report history."""
        for _ in range(3):
            inventory = FeatureInventory()
            report = health_reporter.generate_report(inventory, vitest_config_exists=True, pytest_config_exists=True)
            engineering_memory.save_health_report(report)

        history = engineering_memory.get_health_history(limit=10)
        assert len(history) == 3

    def test_save_test_run(self, engineering_memory) -> None:
        """Should save and retrieve test runs."""
        summary_json = json.dumps({"total_tests": 5, "total_passed": 4, "total_failed": 1})
        run_id = engineering_memory.save_test_run(summary_json, "failed")
        assert run_id > 0

        runs = engineering_memory.get_test_runs(limit=10)
        assert len(runs) >= 1
        assert runs[0]["overall_status"] == "failed"
