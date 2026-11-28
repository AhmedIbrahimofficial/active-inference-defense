"""Safe path configuration and boundary enforcement for the Digital Twin.

All discovery and file reading must pass through resolve_safe_path to prevent
path traversal outside the configured AISS project root.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field


class TwinConfig(BaseModel):
    """Runtime configuration for the Digital Twin discovery engine."""

    model_config = {"arbitrary_types_allowed": True}

    # Repository root — all discovered paths must be relative to this.
    project_root: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent.parent)

    # Directories to skip during recursive discovery.
    excluded_dirs: set[str] = Field(
        default_factory=lambda: {
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            "dist",
            "build",
            "coverage",
            ".next",
            ".turbo",
            ".coverage_tmp",
            "datasets",
            "supabase",
            "public",
        }
    )

    # Maximum file size to read (1 MB).
    max_file_bytes: int = 1_000_000

    # Maximum recursion depth.
    max_scan_depth: int = 30

    # Debounce for file watcher events (seconds).
    debounce_seconds: float = 0.5

    # Allowed source file extensions.
    allowed_extensions: set[str] = Field(
        default_factory=lambda: {
            ".py",
            ".js",
            ".ts",
            ".tsx",
            ".jsx",
            ".json",
            ".yaml",
            ".yml",
            ".toml",
            ".md",
        }
    )


def is_excluded_path(root: Path, candidate: Path, excluded_dirs: set[str]) -> bool:
    """Return True when *candidate* is outside *root* or under an ignored directory."""
    try:
        relative = resolve_safe_path(root, candidate).relative_to(root.resolve())
    except (OSError, ValueError):
        return True
    return any(part in excluded_dirs for part in relative.parts)


def resolve_safe_path(root: Path, candidate: Path) -> Path:
    """Resolve *candidate* and verify it is inside *root*.

    Raises ValueError if the resolved path escapes root.  This prevents path
    traversal attacks when paths are supplied from API requests or discovered
    files that contain symlinks to external locations.

    Parameters
    ----------
    root:
        Absolute, resolved project root path.
    candidate:
        Path to validate (may be relative or contain ``..`` components).

    Returns
    -------
    Path
        Resolved absolute path guaranteed to be inside *root*.
    """
    root = root.resolve()
    # strict=False: file need not exist yet (created files are still validated).
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise ValueError(
            f"Path escapes configured project root: {resolved!r} not inside {root!r}"
        )
    return resolved
