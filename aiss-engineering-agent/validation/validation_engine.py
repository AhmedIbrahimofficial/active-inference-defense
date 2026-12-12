"""Module 6 — Validation & Regression Engine.

Determines whether a proposed patch actually works and whether it
introduces new problems.  A patch that removes one error but introduces
three others is NOT a successful repair.

Pipeline:
  1. Patch integrity (syntax, hash, scope)
  2. Lint / formatting checks (ruff for Python)
  3. Type checks (where configured)
  4. Affected unit tests (incremental selection via Module 1 impact)
  5. Affected integration tests
  6. Baseline comparison (before vs after)
  7. Repair verification (does the original failure still occur?)
  8. Regression detection (new failures not in baseline?)
  9. Security checks (no new sensitive data exposure)

Uses subprocess to run pytest.  Never executes generated code in the
main application environment — tests run in isolation via pytest subprocess.
"""

from __future__ import annotations

import ast
import logging
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from repair.file_safety import canonical_target, hash_bytes, hash_file
from validation.validation_models import (
    TestResult,
    ValidationReport,
    ValidationVerdict,
)

logger = logging.getLogger(__name__)

# Test execution timeout per file (seconds)
_TEST_TIMEOUT_S = 90


class ValidationEngine:
    """Module 6 main engine.

    Usage:
        engine = ValidationEngine()
        report = engine.validate(patch, plan, baseline_failures=[...])
    """

    def __init__(self, project_root: Path | None = None) -> None:
        from config import config as cfg
        self._project_root = project_root or cfg.project_root
        self._agent_dir = cfg.agent_dir

    def validate(
        self,
        patch: Any,                     # GeneratedPatch (Module 5)
        plan: Any = None,                # RepairPlan (Module 3)
        baseline_failures: list[str] | None = None,
        affected_test_files: list[str] | None = None,
        root_cause_description: str = "",
    ) -> ValidationReport:
        """Run the full validation pipeline on a generated patch.

        Args:
            patch: GeneratedPatch object with file_patches.
            plan: RepairPlan for context.
            baseline_failures: Test names that failed BEFORE the patch.
            affected_test_files: Test files to run (from Module 1 impact).
            root_cause_description: Used for repair verification.

        Returns:
            ValidationReport with verdict and evidence.
        """
        report = ValidationReport(
            patch_id=getattr(patch, "patch_id", ""),
            plan_id=getattr(plan, "plan_id", "") if plan else "",
        )
        t0 = time.perf_counter()
        baseline_failures = baseline_failures or []
        affected_test_files = affected_test_files or []

        # 1. Patch integrity
        report.patch_integrity_ok = self._check_integrity(patch)
        if not report.patch_integrity_ok:
            report.verdict = ValidationVerdict.FAILED
            report.validation_errors.append("Patch integrity check failed")
            self._finalize(report, t0)
            return report

        # 2. Syntax checks
        report.syntax_errors = self._check_syntax(patch)
        if report.syntax_errors:
            report.verdict = ValidationVerdict.FAILED
            self._finalize(report, t0)
            return report

        # 3. Lint checks (ruff)
        report.lint_errors = self._check_lint(patch)

        # 4. Run affected tests
        if affected_test_files:
            test_results = self._run_tests(affected_test_files)
            report.test_results = test_results
            report.tests_run = sum(1 for t in test_results if t.status in ("passed", "failed", "error"))
            report.tests_passed = sum(1 for t in test_results if t.status == "passed")
            report.tests_failed = sum(1 for t in test_results if t.status in ("failed", "error"))
            report.tests_skipped = sum(1 for t in test_results if t.status == "skipped")
        else:
            report.validation_errors.append("No affected test files specified — tests skipped")

        # 5. Baseline comparison
        current_failures = [t.test_name for t in report.test_results if t.status in ("failed", "error")]
        report.baseline_failures = baseline_failures
        report.new_failures = [f for f in current_failures if f not in baseline_failures]
        report.resolved_failures = [f for f in baseline_failures if f not in current_failures]
        report.regression_detected = len(report.new_failures) > 0

        # 6. Repair verification
        if root_cause_description and baseline_failures:
            report.root_cause_addressed = bool(baseline_failures) and set(baseline_failures).issubset(
                set(report.resolved_failures)
            )
            report.root_cause_verification = (
                f"Of {len(baseline_failures)} baseline failures, "
                f"{len(report.resolved_failures)} resolved, "
                f"{len(report.new_failures)} new."
            )

        # 7. Security check (basic: no new sensitive patterns in patch)
        report.security_findings = self._security_check(patch)

        # 8. Determine verdict
        report.verdict = self._determine_verdict(report)

        self._finalize(report, t0)
        logger.info(
            "ValidationEngine: patch=%s verdict=%s tests=%d passed=%d failed=%d regressions=%d",
            report.patch_id, report.verdict.value,
            report.tests_run, report.tests_passed, report.tests_failed,
            len(report.new_failures),
        )
        return report

    # ── Integrity ─────────────────────────────────────────────────────

    def run_baseline(self, test_files: list[str]) -> list[TestResult]:
        """Run the same affected tests before mutation for failure replay."""
        return self._run_tests(test_files)

    def _check_integrity(self, patch: Any) -> bool:
        file_patches = getattr(patch, "file_patches", [])
        if not file_patches:
            return False
        for fp in file_patches:
            if not getattr(fp, "unified_diff", "").strip():
                return False
            if not getattr(fp, "file_path", ""):
                return False
            try:
                target = canonical_target(self._project_root, fp.file_path)
                patched_bytes = fp.patched_content.encode("utf-8")
                if not fp.patched_hash or fp.patched_hash != hash_bytes(patched_bytes):
                    return False
                if not target.is_file() or hash_file(target) != fp.patched_hash:
                    return False
            except (OSError, ValueError, UnicodeError):
                return False
        return True

    # ── Syntax ────────────────────────────────────────────────────────

    def _check_syntax(self, patch: Any) -> list[str]:
        errors: list[str] = []
        for fp in getattr(patch, "file_patches", []):
            suffix = Path(fp.file_path).suffix.lower()
            if suffix == ".py" and fp.patched_content:
                try:
                    ast.parse(fp.patched_content)
                except SyntaxError as exc:
                    errors.append(f"{fp.file_path}: {exc}")
        return errors

    # ── Lint ──────────────────────────────────────────────────────────

    def _check_lint(self, patch: Any) -> list[str]:
        errors: list[str] = []
        for fp in getattr(patch, "file_patches", []):
            suffix = Path(fp.file_path).suffix.lower()
            if suffix != ".py" or not fp.patched_content:
                continue
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "ruff", "check", "--select", "E,F,W", "--no-cache", "-"],
                    input=fp.patched_content,
                    capture_output=True, text=True, timeout=15,
                )
                if proc.returncode != 0 and proc.stdout.strip():
                    # Only capture first few lines
                    lines = proc.stdout.strip().splitlines()[:5]
                    errors.append(f"{fp.file_path}: {'; '.join(lines)}")
            except (subprocess.TimeoutExpired, FileNotFoundError, Exception) as exc:
                logger.debug("Lint check failed for %s: %s", fp.file_path, exc)
        return errors

    # ── Test execution ────────────────────────────────────────────────

    def _run_tests(self, test_files: list[str]) -> list[TestResult]:
        results: list[TestResult] = []
        for test_rel in test_files:
            supplied = Path(test_rel)
            test_path = supplied if supplied.is_absolute() else self._project_root / supplied
            if not test_path.exists() and test_rel.startswith(("tests/", "intelligence/tests/")):
                test_path = self._agent_dir / test_rel
            if not test_path.exists():
                results.append(TestResult(
                    test_name=f"{test_rel}::collection",
                    test_file=test_rel,
                    status="error",
                    error_message="File not found",
                ))
                continue

            try:
                with tempfile.TemporaryDirectory(prefix="aiss-validation-") as temp_dir:
                    junit_path = Path(temp_dir) / "pytest.xml"
                    cmd = [
                        sys.executable, "-m", "pytest",
                        str(test_path),
                        "--tb=short", "--no-header", "-q", "-x",
                        "-p", "no:cacheprovider",
                        "--override-ini=addopts=",
                        f"--junitxml={junit_path}",
                    ]
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True, timeout=_TEST_TIMEOUT_S,
                    )
                    output = (proc.stdout + proc.stderr)[-4000:]
                    if junit_path.exists():
                        results.extend(self._parse_junit(junit_path, test_rel, output))
                    elif proc.returncode == 0:
                        results.append(TestResult(
                            test_name=f"{test_rel}::collection",
                            test_file=test_rel,
                            status="error",
                            error_message="pytest produced no test results",
                        ))
                    else:
                        results.append(TestResult(
                            test_name=f"{test_rel}::collection",
                            test_file=test_rel,
                            status="error",
                            output=output,
                            error_message=output[-1000:],
                        ))
            except subprocess.TimeoutExpired:
                results.append(TestResult(
                    test_name=f"{test_rel}::execution",
                    test_file=test_rel,
                    status="error",
                    error_message=f"Timeout ({_TEST_TIMEOUT_S}s)",
                ))
            except Exception as exc:
                results.append(TestResult(
                    test_name=f"{test_rel}::execution",
                    test_file=test_rel,
                    status="error",
                    error_message=str(exc),
                ))
        return results

    @staticmethod
    def _parse_junit(path: Path, test_file: str, output: str) -> list[TestResult]:
        results: list[TestResult] = []
        try:
            root = ET.parse(path).getroot()
            for case in root.iter("testcase"):
                classname = case.get("classname", "")
                name = case.get("name", "unnamed")
                test_name = f"{test_file}::{classname}::{name}" if classname else f"{test_file}::{name}"
                failure = case.find("failure")
                error = case.find("error")
                skipped = case.find("skipped")
                detail = failure if failure is not None else error
                if error is not None:
                    status = "error"
                elif failure is not None:
                    status = "failed"
                elif skipped is not None:
                    status = "skipped"
                else:
                    status = "passed"
                results.append(TestResult(
                    test_name=test_name,
                    test_file=test_file,
                    status=status,
                    duration_ms=int(float(case.get("time", "0")) * 1000),
                    output=output[-500:] if detail is not None else "",
                    error_message=(detail.text or detail.get("message", ""))[-1000:] if detail is not None else "",
                ))
        except (OSError, ET.ParseError) as exc:
            results.append(TestResult(
                test_name=f"{test_file}::collection",
                test_file=test_file,
                status="error",
                error_message=f"Could not parse pytest results: {exc}",
            ))
        return results

    # ── Security ──────────────────────────────────────────────────────

    def _security_check(self, patch: Any) -> list[str]:
        findings: list[str] = []
        sensitive_patterns = [
            (r"password\s*=\s*['\"]", "hardcoded password"),
            (r"api_key\s*=\s*['\"]", "hardcoded API key"),
            (r"secret\s*=\s*['\"]", "hardcoded secret"),
            (r"token\s*=\s*['\"]", "hardcoded token"),
        ]
        import re
        for fp in getattr(patch, "file_patches", []):
            content = getattr(fp, "patched_content", "")
            for pattern, desc in sensitive_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    findings.append(f"{fp.file_path}: {desc}")
        return findings

    # ── Verdict ───────────────────────────────────────────────────────

    def _determine_verdict(self, report: ValidationReport) -> ValidationVerdict:
        # Failed syntax → FAILED
        if report.syntax_errors:
            return ValidationVerdict.FAILED
        # No tests run → INCONCLUSIVE
        if report.tests_run == 0:
            return ValidationVerdict.INCONCLUSIVE
        # Regressions or security findings → FAILED
        if report.regression_detected:
            return ValidationVerdict.FAILED
        if report.security_findings:
            return ValidationVerdict.FAILED
        # All tests pass and root cause addressed → PASSED
        if report.tests_failed == 0 and report.root_cause_addressed:
            return ValidationVerdict.PASSED
        # All tests pass but root cause not verified → PARTIAL
        if report.tests_failed == 0:
            return ValidationVerdict.PARTIAL
        # Some failures remain → FAILED
        return ValidationVerdict.FAILED

    def _finalize(self, report: ValidationReport, t0: float) -> None:
        report.completed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        report.duration_ms = int((time.perf_counter() - t0) * 1000)
