"""Tests for the test orchestrator.

Tests:
- Test file discovery
- Framework detection
- Test name extraction
- Test execution (vitest and pytest)
"""

from __future__ import annotations

from pathlib import Path

from config import config
from discovery.source_scanner import SourceScanner
from testing.test_orchestrator import (
    TestOrchestrator,
    TestStatus,
)


class TestTestOrchestrator:
    """Tests for TestOrchestrator."""

    def test_discovers_test_files(self, source_scanner: SourceScanner, test_orchestrator: TestOrchestrator) -> None:
        """Should discover test files in the project."""
        files = source_scanner.scan()
        test_files = test_orchestrator.discover_test_files(files)

        assert len(test_files) > 0, "Expected to find test files"
        # Should find app-routing.test.tsx
        test_names = {Path(tf.path).name for tf in test_files}
        assert "app-routing.test.tsx" in test_names, \
            f"Expected app-routing.test.tsx, got: {test_names}"

    def test_detects_vitest_framework(self, source_scanner: SourceScanner, test_orchestrator: TestOrchestrator) -> None:
        """Should detect vitest as the framework for JS/TS test files."""
        files = source_scanner.scan()
        test_files = test_orchestrator.discover_test_files(files)

        vitest_files = [tf for tf in test_files if tf.framework.value == "vitest"]
        assert len(vitest_files) > 0, "Expected to find vitest test files"

    def test_extracts_test_names(self, source_scanner: SourceScanner, test_orchestrator: TestOrchestrator) -> None:
        """Should extract test/describe/it block names."""
        files = source_scanner.scan()
        test_files = test_orchestrator.discover_test_files(files)

        # At least one test file should have test names
        files_with_names = [tf for tf in test_files if len(tf.test_names) > 0]
        assert len(files_with_names) > 0, "Expected test files with extracted names"

    def test_pytest_runs(self, test_orchestrator: TestOrchestrator) -> None:
        """Should run pytest for the engineering agent's own tests."""
        import pytest
        pytest.importorskip("pytest")  # ensure pytest available
        result = test_orchestrator.run_pytest(config.agent_dir)

        assert result.suite_name == "pytest"
        # pytest should at least run (might have failures in dev, but should execute)
        assert result.status in (TestStatus.PASSED, TestStatus.FAILED, TestStatus.ERROR)
        assert result.duration_ms > 0

    def test_vitest_detection(self, test_orchestrator: TestOrchestrator) -> None:
        """Should detect vitest configuration."""
        vitest_config = config.project_root / config.vitest_config
        assert vitest_config.exists(), "Expected vitest.config.ts to exist"

    def test_run_all_returns_summary(self, test_orchestrator: TestOrchestrator) -> None:
        """run_all should return a TestRunSummary."""
        summary = test_orchestrator.run_all(config.project_root)

        assert summary.total_suites > 0
        assert len(summary.results) > 0
        # Each result should have a suite name and status
        for r in summary.results:
            assert r.suite_name != ""
            assert r.status in TestStatus

    def test_discovers_agent_test_files(self, test_orchestrator: TestOrchestrator) -> None:
        """Should discover the engineering agent's own test files."""
        agent_tests = test_orchestrator.discover_agent_test_files()

        assert len(agent_tests) >= 4, f"Expected at least 4 agent test files, got {len(agent_tests)}"
        names = {Path(tf.path).name for tf in agent_tests}
        expected = {"test_discovery.py", "test_registry.py", "test_orchestrator.py", "test_reporting.py"}
        assert expected.issubset(names), f"Expected {expected} to be subset of {names}"

    def test_agent_tests_are_pytest(self, test_orchestrator: TestOrchestrator) -> None:
        """Agent test files should be detected as pytest framework."""
        agent_tests = test_orchestrator.discover_agent_test_files()

        for tf in agent_tests:
            assert tf.framework.value == "pytest", f"Expected pytest for {tf.path}"

    def test_discover_all_tests_classifies(self, source_scanner: SourceScanner, test_orchestrator: TestOrchestrator) -> None:
        """discover_all_tests should return both AISS app and agent tests."""
        files = source_scanner.scan()
        aiss_tests, agent_tests = test_orchestrator.discover_all_tests(files)

        assert len(aiss_tests) > 0, "Expected AISS app test files"
        assert len(agent_tests) >= 4, f"Expected at least 4 agent test files, got {len(agent_tests)}"
        # Agent tests should not overlap with AISS tests
        aiss_paths = {tf.path for tf in aiss_tests}
        agent_paths = {tf.path for tf in agent_tests}
        assert not (aiss_paths & agent_paths), "Test files should not overlap"
