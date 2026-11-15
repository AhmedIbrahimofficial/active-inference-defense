"""Integration test runner.

Phase A: Provides the interface for running integration tests.
Actual integration test execution is deferred to Phase B when the agent
has repair capabilities to validate against.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from config import config
from testing.test_orchestrator import TestResult, TestStatus


@dataclass
class IntegrationTestConfig:
    """Configuration for an integration test run."""

    test_pattern: str = "**/*.integration.test.{ts,tsx,js}"
    timeout_seconds: int = 300
    parallel: bool = False


class IntegrationTestRunner:
    """Runs integration tests for the AISS project."""

    def __init__(self) -> None:
        self.cfg = config

    def discover_integration_tests(self) -> list[Path]:
        """Find integration test files in the project."""
        import os
        results: list[Path] = []
        ignore_names = set(self.cfg.ignore_dirs)

        def _scan_dir(directory: Path) -> None:
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        if entry.name in ignore_names:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            name = entry.name
                            if "integration" in name and ("test" in name or "spec" in name):
                                if Path(name).suffix in (".ts", ".tsx", ".js"):
                                    results.append(Path(entry.path))
            except (OSError, PermissionError):
                pass

        _scan_dir(self.cfg.project_root)
        return results

    def run(self, cfg: IntegrationTestConfig | None = None) -> TestResult:
        """Run integration tests.

        Phase A: Discovers tests but reports NOT_RUN since integration
        test execution requires a running application instance.
        """
        result = TestResult(
            suite_name="integration",
            framework=None,  # type: ignore[arg-type]
            status=TestStatus.NOT_RUN,
        )

        tests = self.discover_integration_tests()
        result.total = len(tests)
        result.output = f"Discovered {len(tests)} integration test files:\n"
        for t in tests:
            result.output += f"  - {t.relative_to(self.cfg.project_root)}\n"
        result.error_message = "Integration test execution deferred to Phase B"

        return result
