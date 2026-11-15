"""Security validator (Phase B stub).

In Phase A this module is a placeholder. The actual implementation will
use Semgrep for static security analysis before accepting changes.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SecurityResult:
    """Result of security validation."""

    passed: bool
    findings: list[dict]
    severity_counts: dict[str, int]


class SecurityValidator:
    """Validates changes for security issues.

    Phase B: Will use Semgrep for static security analysis.
    """

    def __init__(self) -> None:
        pass

    def validate(self, file_path: str | None = None) -> SecurityResult:
        """Run security validation.

        Phase A: Returns a placeholder result.
        """
        return SecurityResult(
            passed=False,
            findings=[],
            severity_counts={},
        )
