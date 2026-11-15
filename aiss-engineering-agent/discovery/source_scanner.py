"""Walk the AISS repository and identify all source files.

This module performs the first step of discovery: it traverses the project
directory tree, filters out ignored paths, and returns a structured list of
source files with metadata (language, size, line count, content hash).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from config import AgentConfig, config
from registry.models import Language, SourceFile


class SourceScanner:
    """Scans the repository for source files."""

    def __init__(self, cfg: AgentConfig | None = None) -> None:
        self.cfg = cfg or config

    def _compute_sha256(self, path: Path) -> str:
        """Compute SHA-256 hash of file contents."""
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
        except (OSError, PermissionError):
            return ""
        return h.hexdigest()

    def _count_lines(self, path: Path) -> int:
        """Count the number of lines in a file."""
        try:
            with open(path, "rb") as f:
                return sum(1 for _ in f)
        except (OSError, PermissionError):
            return 0

    def scan(self, root: Path | None = None) -> list[SourceFile]:
        """Walk the repository and return all source files.

        Args:
            root: Optional override for the scan root. Defaults to project_root.

        Returns:
            A list of SourceFile objects sorted by relative path.
        """
        scan_root = root or self.cfg.project_root
        results: list[SourceFile] = []
        ignore_names = set(self.cfg.ignore_dirs)
        ext_map = self.cfg.source_extensions

        # Fast recursive scan using os.scandir (avoids Python rglob overhead)
        def _scan_dir(directory: Path) -> None:
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        if entry.name in ignore_names:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            ext = Path(entry.name).suffix.lower()
                            if ext not in ext_map:
                                continue
                            try:
                                size = entry.stat().st_size
                            except OSError:
                                continue
                            if size == 0:
                                continue

                            language = Language(ext_map[ext])
                            full_path = Path(entry.path)

                            # Line count (fast binary read)
                            line_count = self._count_lines(full_path)
                            sha = self._compute_sha256(full_path)

                            try:
                                relative = str(full_path.relative_to(scan_root)).replace("\\", "/")
                            except ValueError:
                                relative = str(full_path).replace("\\", "/")

                            results.append(
                                SourceFile(
                                    path=str(full_path),
                                    relative_path=relative,
                                    language=language,
                                    size_bytes=size,
                                    line_count=line_count,
                                    sha256=sha,
                                )
                            )
            except (OSError, PermissionError):
                pass

        _scan_dir(scan_root)
        results.sort(key=lambda f: f.relative_path)
        return results

    def scan_manifests(self, root: Path | None = None) -> list[Path]:
        """Find all manifest files (package.json, pyproject.toml, etc.)."""
        scan_root = root or self.cfg.project_root
        ignore_names = set(self.cfg.ignore_dirs)
        manifest_names = set(self.cfg.manifest_files)
        manifests: list[Path] = []

        def _scan_dir(directory: Path) -> None:
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        if entry.name in ignore_names:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False) and entry.name in manifest_names:
                            manifests.append(Path(entry.path))
            except (OSError, PermissionError):
                pass

        _scan_dir(scan_root)
        return sorted(manifests)
