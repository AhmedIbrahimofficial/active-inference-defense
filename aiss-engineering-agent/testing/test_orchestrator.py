"""Orchestrates test discovery and safe test execution.

Phase A responsibilities:
- Discover test files in the repository
- Identify the test framework (vitest, pytest)
- Execute test suites in controlled environments
- Collect and report results

The orchestrator never modifies source code. It only reads and runs tests.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from config import config
from registry.models import SourceFile, TestFileDef, TestFramework


class TestStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    NOT_RUN = "not_run"


@dataclass
class TestResult:
    """Result of running a test suite."""

    suite_name: str
    framework: TestFramework
    status: TestStatus
    total: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    duration_ms: int = 0
    output: str = ""
    error_message: str = ""


@dataclass
class TestRunSummary:
    """Summary of a full test orchestration run."""

    results: list[TestResult] = field(default_factory=list)
    total_suites: int = 0
    total_tests: int = 0
    total_passed: int = 0
    total_failed: int = 0
    total_errors: int = 0
    total_skipped: int = 0
    total_duration_ms: int = 0
    overall_status: TestStatus = TestStatus.NOT_RUN


class TestOrchestrator:
    """Discovers and runs tests in the AISS repository."""

    def __init__(self) -> None:
        self.cfg = config

    # ── Test discovery ───────────────────────────────────────────────────

    def discover_test_files(self, source_files: list[SourceFile]) -> list[TestFileDef]:
        """Identify test files from the source file list.

        A file is considered a test file if its name matches a test pattern
        defined in the configuration.
        """
        test_files: list[TestFileDef] = []

        for sf in source_files:
            filename = Path(sf.path).name
            is_test = False
            for pattern in self.cfg.test_patterns:
                if fnmatch.fnmatch(filename, pattern):
                    is_test = True
                    break

            if not is_test:
                continue

            # Determine framework
            framework = self._detect_framework(sf)

            # Extract test names from file
            test_names = self._extract_test_names(sf)

            test_files.append(
                TestFileDef(
                    path=sf.path,
                    relative_path=sf.relative_path,
                    language=sf.language,
                    framework=framework,
                    test_names=test_names,
                    line_count=sf.line_count,
                )
            )

        return test_files

    def discover_agent_test_files(self) -> list[TestFileDef]:
        """Discover test files in the engineering agent's own tests/ directory.

        These files are excluded from the main source scan (because
        'aiss-engineering-agent' is in ignore_dirs), so they need to be
        discovered separately.
        """
        test_dir = self.cfg.agent_dir / "tests"
        test_files: list[TestFileDef] = []

        if not test_dir.exists():
            return test_files

        for path in test_dir.iterdir():
            if not path.is_file():
                continue
            if path.name == "__init__.py" or path.name == "conftest.py":
                continue

            ext = path.suffix.lower()
            if ext not in self.cfg.source_extensions:
                continue

            language_str = self.cfg.source_extensions[ext]

            # Check if it matches test patterns
            filename = path.name
            is_test = False
            for pattern in self.cfg.test_patterns:
                if fnmatch.fnmatch(filename, pattern):
                    is_test = True
                    break

            if not is_test:
                continue

            # Build a SourceFile-like object for framework detection
            try:
                with open(path, encoding="utf-8") as f:
                    content = f.read()
                line_count = content.count("\n") + 1
            except (OSError, UnicodeDecodeError):
                line_count = 0
                content = ""

            # Determine framework
            from registry.models import Language
            framework = TestFramework.PYTEST  # Engineering agent uses pytest

            # Extract test names
            test_names: list[str] = []
            import re
            for m in re.finditer(r"def (test_\w+)\s*\(", content):
                test_names.append(m.group(1))
            for m in re.finditer(r"class (Test\w+)\s*[\(:]", content):
                test_names.append(m.group(1))

            relative = str(path.relative_to(self.cfg.agent_dir)).replace("\\", "/")

            test_files.append(
                TestFileDef(
                    path=str(path),
                    relative_path=relative,
                    language=Language.PYTHON,
                    framework=framework,
                    test_names=test_names,
                    line_count=line_count,
                )
            )

        return test_files

    def discover_all_tests(
        self, source_files: list[SourceFile]
    ) -> tuple[list[TestFileDef], list[TestFileDef]]:
        """Discover all test files: AISS app tests + engineering agent tests.

        Returns:
            A tuple of (aiss_app_tests, agent_tests) for classification.
        """
        aiss_app_tests = self.discover_test_files(source_files)
        agent_tests = self.discover_agent_test_files()
        return aiss_app_tests, agent_tests

    def _detect_framework(self, source_file: SourceFile) -> TestFramework:
        """Detect the test framework for a source file."""
        try:
            with open(source_file.path, encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError):
            return TestFramework.UNKNOWN

        if source_file.language.value == "python":
            if "import pytest" in content or "from pytest" in content:
                return TestFramework.PYTEST
            if "import unittest" in content:
                return TestFramework.PYTEST  # pytest can run unittest
            return TestFramework.UNKNOWN

        # JS/TS
        if "vitest" in content or "from vitest" in content or 'from "vitest"' in content:
            return TestFramework.VITEST
        if "jest" in content or "from jest" in content:
            return TestFramework.VITEST  # vitest is jest-compatible
        return TestFramework.UNKNOWN

    def _extract_test_names(self, source_file: SourceFile) -> list[str]:
        """Extract test/describe/it block names from a test file."""
        try:
            with open(source_file.path, encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError):
            return []

        names: list[str] = []

        if source_file.language.value == "python":
            # def test_foo(): or class TestFoo:
            for m in re.finditer(r"def (test_\w+)\s*\(", content):
                names.append(m.group(1))
            for m in re.finditer(r"class (Test\w+)\s*[\(:]", content):
                names.append(m.group(1))
        else:
            # JS/TS: describe("name", ...), it("name", ...), test("name", ...)
            for pattern in [r'describe\s*\(\s*["\']([^"\']+)', r'\bit\s*\(\s*["\']([^"\']+)', r'\btest\s*\(\s*["\']([^"\']+)']:
                for m in re.finditer(pattern, content):
                    names.append(m.group(1))

        return names

    # ── Test execution ──────────────────────────────────────────────────

    def run_vitest(self, project_root: Path | None = None) -> TestResult:
        """Run the vitest test suite for the project."""
        root = project_root or self.cfg.project_root
        result = TestResult(
            suite_name="vitest",
            framework=TestFramework.VITEST,
            status=TestStatus.NOT_RUN,
        )

        # Check if vitest is available
        vitest_config = root / self.cfg.vitest_config
        if not vitest_config.exists():
            result.status = TestStatus.SKIPPED
            result.error_message = f"Vitest config not found: {vitest_config}"
            return result

        # Check if npx/bunx is available
        cmd = self._find_test_runner("vitest", root)
        if cmd is None:
            result.status = TestStatus.SKIPPED
            result.error_message = "No test runner found (npx/bunx)"
            return result

        start = time.time()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=120,
            )
            result.duration_ms = int((time.time() - start) * 1000)
            result.output = proc.stdout + proc.stderr

            if proc.returncode == 0:
                result.status = TestStatus.PASSED
            else:
                result.status = TestStatus.FAILED
                result.error_message = f"Exit code: {proc.returncode}"

            # Parse output for test counts
            self._parse_vitest_output(result, proc.stdout + proc.stderr)

        except subprocess.TimeoutExpired:
            result.status = TestStatus.ERROR
            result.error_message = "Test execution timed out (120s)"
            result.duration_ms = 120000
        except FileNotFoundError as e:
            result.status = TestStatus.ERROR
            result.error_message = str(e)

        return result

    def run_pytest(self, project_root: Path | None = None) -> TestResult:
        """Run pytest for the engineering agent's own test suite."""
        root = project_root or self.cfg.agent_dir
        result = TestResult(
            suite_name="pytest",
            framework=TestFramework.PYTEST,
            status=TestStatus.NOT_RUN,
        )

        # Run a specific fast test file to verify pytest execution works.
        # Running all tests would cause recursion and be too slow.
        cmd = [
            "python", "-m", "pytest",
            str(root / "tests" / "test_registry.py"),
            "-v", "--tb=short", "--no-header", "-q",
        ]
        start = time.time()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
            )
            result.duration_ms = int((time.time() - start) * 1000)
            result.output = proc.stdout + proc.stderr

            if proc.returncode == 0:
                result.status = TestStatus.PASSED
            else:
                result.status = TestStatus.FAILED
                result.error_message = f"Exit code: {proc.returncode}"

            self._parse_pytest_output(result, proc.stdout + proc.stderr)

        except subprocess.TimeoutExpired:
            result.status = TestStatus.ERROR
            result.error_message = "Test execution timed out (120s)"
            result.duration_ms = 120000
        except FileNotFoundError as e:
            result.status = TestStatus.ERROR
            result.error_message = str(e)

        return result

    def _find_test_runner(self, tool: str, root: Path) -> list[str] | None:
        """Find an available test runner command."""
        # Try bunx first (project uses bun)
        for runner in ["bunx", "npx"]:
            try:
                check = subprocess.run(
                    [runner, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if check.returncode == 0:
                    return [runner, tool, "run"]
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
        return None

    def _parse_vitest_output(self, result: TestResult, output: str) -> None:
        """Parse vitest output for test counts."""
        # vitest output format: "Tests  X passed (Y)"
        for line in output.split("\n"):
            if "passed" in line.lower() or "failed" in line.lower():
                passed_match = re.search(r"(\d+)\s+passed", line)
                failed_match = re.search(r"(\d+)\s+failed", line)
                skipped_match = re.search(r"(\d+)\s+(?:skipped|todo)", line)
                if passed_match:
                    result.passed = int(passed_match.group(1))
                if failed_match:
                    result.failed = int(failed_match.group(1))
                if skipped_match:
                    result.skipped = int(skipped_match.group(1))
                result.total = result.passed + result.failed + result.skipped

    def _parse_pytest_output(self, result: TestResult, output: str) -> None:
        """Parse pytest output for test counts."""
        for line in output.split("\n"):
            if "passed" in line and "failed" not in line and "error" not in line:
                match = re.search(r"(\d+)\s+passed", line)
                if match:
                    result.passed = int(match.group(1))
            if "failed" in line:
                match = re.search(r"(\d+)\s+failed", line)
                if match:
                    result.failed = int(match.group(1))
            if "error" in line:
                match = re.search(r"(\d+)\s+error", line)
                if match:
                    result.errors = int(match.group(1))
            if "skipped" in line:
                match = re.search(r"(\d+)\s+skipped", line)
                if match:
                    result.skipped = int(match.group(1))
        result.total = result.passed + result.failed + result.errors + result.skipped

    # ── Orchestration ───────────────────────────────────────────────────

    def run_all(self, project_root: Path | None = None) -> TestRunSummary:
        """Run all available test suites and return a summary."""
        summary = TestRunSummary()
        root = project_root or self.cfg.project_root

        # Run vitest for the JS/TS project
        vitest_result = self.run_vitest(root)
        summary.results.append(vitest_result)

        # Run pytest for the engineering agent's own tests
        pytest_result = self.run_pytest(self.cfg.agent_dir)
        summary.results.append(pytest_result)

        # Aggregate
        summary.total_suites = len(summary.results)
        for r in summary.results:
            summary.total_tests += r.total
            summary.total_passed += r.passed
            summary.total_failed += r.failed
            summary.total_errors += r.errors
            summary.total_skipped += r.skipped
            summary.total_duration_ms += r.duration_ms

        if summary.total_failed > 0 or summary.total_errors > 0:
            summary.overall_status = TestStatus.FAILED
        elif summary.total_passed > 0:
            summary.overall_status = TestStatus.PASSED
        else:
            summary.overall_status = TestStatus.NOT_RUN

        return summary
