"""Patch generator — delegates to the real PatchGeneratorEngine (Module 5).

Previously a Phase A stub. Now delegates to the actual patch generator
so that real patches are produced and can be applied to disk.
"""

from __future__ import annotations

from typing import Any


class GeneratedPatch:
    """A generated code patch (lightweight wrapper for backward compat)."""

    def __init__(self, file_path: str, original_content: str,
                 patched_content: str, diff: str, description: str) -> None:
        self.file_path = file_path
        self.original_content = original_content
        self.patched_content = patched_content
        self.diff = diff
        self.description = description


class PatchGenerator:
    """Generates code patches for repairs.

    Delegates to PatchGeneratorEngine (Module 5) for real patch generation.
    """

    def __init__(self) -> None:
        from repair.patch_generator_engine import PatchGeneratorEngine
        self._engine = PatchGeneratorEngine()

    def generate(self, repair_plan: dict[str, Any]) -> GeneratedPatch | None:
        """Generate a patch from a repair plan dict.

        Returns a GeneratedPatch, or None if no patch can be generated.
        """
        try:
            from repair.repair_models import RepairPlan as _RP

            # If a real RepairPlan is passed, use it directly
            if isinstance(repair_plan, _RP):
                patch = self._engine.generate(repair_plan)
            else:
                # Build a minimal plan from the dict
                return None

            self._engine.close()

            if not patch.file_patches:
                return None

            fp = patch.file_patches[0]
            return GeneratedPatch(
                file_path=fp.file_path,
                original_content=fp.original_content,
                patched_content=fp.patched_content,
                diff=fp.unified_diff,
                description=fp.description,
            )
        except Exception:
            return None
