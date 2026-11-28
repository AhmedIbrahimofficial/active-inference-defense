"""Filesystem discovery engine for the Digital Twin (Module 1).

Discovers all relevant source files under the AISS project root with:
  - Bounded recursive traversal (depth + excluded dirs)
  - Symlink rejection (never follow into external locations)
  - SHA-256 file fingerprinting
  - Incremental change detection via ChangeTracker
  - Discovery performance metrics

Safety rules:
  - Never read binary or oversized files.
  - Never execute discovered files.
  - Never follow symlinks.
  - Never scan outside the configured root.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from digital_twin.config import TwinConfig, resolve_safe_path


@dataclass
class FileRecord:
    """A discovered source file with fingerprint metadata."""

    path: str
    relative_path: str
    size_bytes: int
    sha256: str
    modified_at: float
    extension: str

    def fingerprint(self) -> str:
        return self.sha256


@dataclass
class DiscoveryMetrics:
    """Performance metrics for a discovery run."""

    started_at: float = 0.0
    finished_at: float = 0.0
    dirs_scanned: int = 0
    files_found: int = 0
    files_fingerprinted: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def duration_ms(self) -> int:
        return int((self.finished_at - self.started_at) * 1000)


def fingerprint_file(path: Path, max_bytes: int) -> str | None:
    """Compute SHA-256 of a file, or None if unreadable/oversized.

    Never raises; read errors are recorded as None fingerprints.
    """
    if not path.is_file():
        return None
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > max_bytes:
        return None
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(64 * 1024), b""):
                digest.update(chunk)
    except (OSError, PermissionError):
        return None
    return digest.hexdigest()


def discover_files(config: TwinConfig | None = None) -> tuple[list[FileRecord], DiscoveryMetrics]:
    """Walk the project root and return all discovered source files.

    Returns a tuple of (files, metrics).  Only files inside the configured
    project root, with allowed extensions, under the size limit, not in
    excluded directories, and not symlinks are returned.
    """
    cfg = config or TwinConfig()
    metrics = DiscoveryMetrics(started_at=time.time())
    files: list[FileRecord] = []

    root = cfg.project_root.resolve()
    if not root.is_dir():
        metrics.errors.append(f"project root does not exist: {root}")
        metrics.finished_at = time.time()
        return files, metrics

    stack: list[tuple[Path, int]] = [(root, 0)]
    seen_dirs: set[Path] = set()

    while stack:
        directory, depth = stack.pop()
        if depth > cfg.max_scan_depth:
            continue
        if directory in seen_dirs:
            continue
        seen_dirs.add(directory)
        metrics.dirs_scanned += 1

        try:
            entries = list(directory.iterdir())
        except (OSError, PermissionError) as exc:
            metrics.errors.append(f"cannot list {directory}: {exc}")
            continue

        for entry in entries:
            try:
                # Reject symlinks outright — never follow into external trees.
                if entry.is_symlink():
                    continue

                safe = resolve_safe_path(root, entry)

                if safe.is_dir():
                    if safe.name in cfg.excluded_dirs:
                        continue
                    stack.append((safe, depth + 1))
                    continue

                if not safe.is_file():
                    continue

                ext = safe.suffix.lower()
                if ext not in cfg.allowed_extensions:
                    continue

                stat = safe.stat()
                if stat.st_size > cfg.max_file_bytes:
                    continue

                sha = fingerprint_file(safe, cfg.max_file_bytes)
                if sha is None:
                    # Unreadable or oversized — record but do not fabricate a fingerprint.
                    sha = ""
                    metrics.errors.append(f"fingerprint failed: {safe}")
                else:
                    metrics.files_fingerprinted += 1

                rel = safe.relative_to(root).as_posix()
                files.append(
                    FileRecord(
                        path=str(safe),
                        relative_path=rel,
                        size_bytes=stat.st_size,
                        sha256=sha,
                        modified_at=stat.st_mtime,
                        extension=ext,
                    )
                )
            except (OSError, ValueError) as exc:
                metrics.errors.append(f"skipped {entry}: {exc}")
                continue

    metrics.files_found = len(files)
    metrics.finished_at = time.time()
    return files, metrics


def iter_source_files(config: TwinConfig | None = None) -> Iterator[FileRecord]:
    """Lazily yield discovered files (for streaming consumers)."""
    files, _ = discover_files(config)
    yield from files
