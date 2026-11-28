"""Central configuration for the AISS Engineering Agent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

from pydantic import BaseModel


class AgentConfig(BaseModel):
    """Runtime configuration for the engineering agent."""

    # The AISS repository root (parent of this agent's directory).
    project_root: Path = Path(__file__).resolve().parent.parent

    # SQLite database for persistent engineering memory.
    db_path: Path = Path(os.getenv(
        "AISS_DB_PATH",
        str(Path(__file__).resolve().parent / "aiss_engineering.db"),
    ))

    # Unified observability collection and local retention.
    observability_interval_seconds: float = float(os.getenv("AISS_OBSERVABILITY_INTERVAL", "5"))
    observability_retention_days: int = int(os.getenv("AISS_OBSERVABILITY_RETENTION_DAYS", "14"))
    observability_metric_retention_hours: int = int(os.getenv("AISS_OBSERVABILITY_METRIC_RETENTION_HOURS", "72"))
    observability_max_log_rows: int = int(os.getenv("AISS_OBSERVABILITY_MAX_LOG_ROWS", "50000"))
    observability_archive_dir: Path = Path(os.getenv(
        "AISS_OBSERVABILITY_DIR",
        str(Path.home() / ".aiss" / "observability"),
    ))
    observability_dashboard_port: int = int(os.getenv("AISS_DASHBOARD_PORT", "8181"))
    observability_queue_size: int = int(os.getenv("AISS_OBSERVABILITY_QUEUE_SIZE", "1024"))
    observability_delivery_max_attempts: int = int(os.getenv("AISS_OBSERVABILITY_DELIVERY_MAX_ATTEMPTS", "5"))

    # FastAPI server settings.
    api_host: str = "127.0.0.1"
    api_port: int = 8180

    # Directories to ignore when scanning source code.
    ignore_dirs: frozenset[str] = frozenset(
        {
            "node_modules",
            ".git",
            ".kiro",
            ".lovable",
            "dist",
            "build",
            ".next",
            "coverage",
            "aiss-engineering-agent",  # Don't scan ourselves
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "supabase",
            "public",
        }
    )

    # Source file extensions mapped to their language.
    source_extensions: dict[str, str] = {
        ".js": "javascript",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".py": "python",
        ".jsx": "jsx",
    }

    # Config / manifest files worth scanning for dependencies.
    manifest_files: frozenset[str] = frozenset({"package.json", "pyproject.toml", "requirements.txt"})

    # Test file patterns.
    test_patterns: frozenset[str] = frozenset(
        {
            "*.test.ts",
            "*.test.tsx",
            "*.test.js",
            "*.spec.ts",
            "*.spec.tsx",
            "*.spec.js",
            "test_*.py",
            "*_test.py",
        }
    )

    # Test setup/support file patterns (not tests themselves, but test infrastructure).
    test_setup_patterns: frozenset[str] = frozenset(
        {
            "setup.ts",
            "setup.tsx",
            "setup.js",
            "conftest.py",
        }
    )

    # Vitest config file (for JS/TS test detection).
    vitest_config: str = "vitest.config.ts"

    @property
    def agent_dir(self) -> Path:
        """Directory containing this engineering agent."""
        return Path(__file__).resolve().parent

    @property
    def abs_ignore_dirs(self) -> set[Path]:
        """Absolute paths of ignore directories."""
        return {self.project_root / d for d in self.ignore_dirs}

    def is_ignored(self, path: Path) -> bool:
        """Check whether a path falls inside an ignored directory."""
        try:
            path = path.resolve()
        except (OSError, ValueError):
            return True
        for ignored in self.abs_ignore_dirs:
            try:
                path.relative_to(ignored)
                return True
            except ValueError:
                continue
        # Also check individual path components.
        parts = set(path.parts)
        return bool(parts & self.ignore_dirs)


# Singleton config instance.
config: Final[AgentConfig] = AgentConfig()
