"""Module 6 — Validation & Regression Engine models."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ValidationVerdict(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"


class TestResult(BaseModel):
    """A single test execution result within validation."""
    test_name: str = ""
    test_file: str = ""
    status: str = "unknown"  # passed, failed, error, skipped
    duration_ms: int = 0
    output: str = ""
    error_message: str = ""


class ValidationReport(BaseModel):
    """Complete validation result for a patch."""
    validation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    patch_id: str = ""
    plan_id: str = ""
    verdict: ValidationVerdict = ValidationVerdict.INCONCLUSIVE

    # Integrity checks
    patch_integrity_ok: bool = False
    syntax_errors: list[str] = Field(default_factory=list)
    lint_errors: list[str] = Field(default_factory=list)
    type_errors: list[str] = Field(default_factory=list)

    # Test results
    tests_run: int = 0
    tests_passed: int = 0
    tests_failed: int = 0
    tests_skipped: int = 0
    test_results: list[TestResult] = Field(default_factory=list)

    # Baseline comparison
    baseline_failures: list[str] = Field(default_factory=list)  # failures before patch
    new_failures: list[str] = Field(default_factory=list)       # failures introduced by patch
    resolved_failures: list[str] = Field(default_factory=list)  # failures fixed by patch

    # Repair verification
    root_cause_addressed: bool = False
    root_cause_verification: str = ""

    # Regression
    regression_detected: bool = False
    new_exceptions: list[str] = Field(default_factory=list)
    new_errors: list[str] = Field(default_factory=list)

    # Security
    security_findings: list[str] = Field(default_factory=list)

    # Timing
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_ms: int = 0

    # Metadata
    validation_errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
