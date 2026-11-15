"""Unit test runner for JS/TS (vitest) and Python (pytest).

In Phase A this module provides the interface for running unit tests.
The actual execution is delegated to the TestOrchestrator.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from config import config
from testing.test_orchestrator import TestResult


@dataclass
class UnitTestConfig:
    """Configuration for a unit test run."""

    test_path: Path | None = None
    watch: bool = False
    coverage: bool = False
    timeout_seconds: int = 120


class UnitTestRunner:
    """Runs unit tests for the AISS project."""

    def __init__(self) -> None:
        self.cfg = config

    def run_js_unit_tests(self, cfg: UnitTestConfig | None = None) -> TestResult:
        """Run vitest unit tests for the JS/TS project.

        Args:
            cfg: Optional configuration for the test run.

        Returns:
            A TestResult with the outcome.
        """
        from testing.test_orchestrator import TestOrchestrator

        orchestrator = TestOrchestrator()
        result = orchestrator.run_vitest(self.cfg.project_root)

        if cfg and cfg.test_path:
            result.suite_name = f"vitest:{cfg.test_path.name}"

        return result

    def run_py_unit_tests(self, cfg: UnitTestConfig | None = None) -> TestResult:
        """Run pytest unit tests for the engineering agent's own suite.

        Args:
            cfg: Optional configuration for the test run.

        Returns:
            A TestResult with the outcome.
        """
        from testing.test_orchestrator import TestOrchestrator

        orchestrator = TestOrchestrator()
        result = orchestrator.run_pytest(self.cfg.agent_dir)

        if cfg and cfg.test_path:
            result.suite_name = f"pytest:{cfg.test_path.name}"

        return result

    def run_all(self, cfg: UnitTestConfig | None = None) -> list[TestResult]:
        """Run all unit tests and return results."""
        return [self.run_js_unit_tests(cfg), self.run_py_unit_tests(cfg)]
