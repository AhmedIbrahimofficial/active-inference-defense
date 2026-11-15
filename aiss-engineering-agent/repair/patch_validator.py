"""Patch validator (Phase B stub).

In Phase A this module is a placeholder. The actual implementation will
validate generated patches before application.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ValidationResult:
    """Result of patch validation."""

    is_valid: bool
    syntax_errors: list[str]
    type_errors: list[str]
    lint_errors: list[str]


class PatchValidator:
    """Validates generated patches.

    Phase B: Will validate patches for syntax, types, and lint errors
    before application.
    """

    def __init__(self) -> None:
        pass

    def validate(self, patch_content: str, file_path: str) -> ValidationResult:
        """Validate a patch.

        Phase A: Returns an invalid result.
        """
        return ValidationResult(
            is_valid=False,
            syntax_errors=["Patch validation not implemented in Phase A"],
            type_errors=[],
            lint_errors=[],
        )
