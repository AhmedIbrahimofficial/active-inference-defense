"""Incremental file change tracking for the Digital Twin (Module 1).

Compares file fingerprints from two successive scans and reports created,
deleted, and modified files.

Design rules:
  - Incomplete scans are never treated as authoritative deletion lists.
  - Persisted snapshots survive restart.
  - Rename detection is not attempted (would require heuristics); files are
    reported as deleted + created instead.
  - Change events are deduplicated across rapid successive scans.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class ChangeSet:
    """The diff between two fingerprint snapshots."""

    created: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    scan_complete: bool = True

    @property
    def has_changes(self) -> bool:
        return bool(self.created or self.deleted or self.modified)

    @property
    def total_changes(self) -> int:
        return len(self.created) + len(self.deleted) + len(self.modified)

    def to_dict(self) -> dict[str, Any]:
        return {
            "created": self.created,
            "deleted": self.deleted,
            "modified": self.modified,
            "scan_complete": self.scan_complete,
            "total_changes": self.total_changes,
        }


class ChangeTracker:
    """Tracks incremental file changes between consecutive discovery runs.

    ``previous_fingerprints`` maps path → sha256 string from the last
    *completed* scan.  An incomplete scan never updates the baseline.

    Parameters
    ----------
    previous_fingerprints:
        Mapping of ``{relative_path: sha256}`` from the last successful scan.
        If None, an empty baseline is used (all files reported as "created").
    """

    def __init__(
        self,
        previous_fingerprints: dict[str, str] | None = None,
    ) -> None:
        self._previous: dict[str, str] = dict(previous_fingerprints or {})
        self._last_scan_at: datetime | None = None
        self._last_changeset: ChangeSet | None = None

    @property
    def baseline_size(self) -> int:
        return len(self._previous)

    @property
    def last_scan_at(self) -> datetime | None:
        return self._last_scan_at

    def compare(
        self,
        current_fingerprints: dict[str, str],
        scan_complete: bool = True,
    ) -> ChangeSet:
        """Diff *current_fingerprints* against the stored baseline.

        Parameters
        ----------
        current_fingerprints:
            ``{relative_path: sha256}`` from the most recent scan.
        scan_complete:
            Set to False if the scan was interrupted.  In that case the
            baseline is NOT updated, and deleted files are NOT reported
            (since they may simply not have been scanned yet).

        Returns
        -------
        ChangeSet
            The detected changes.
        """
        previous = self._previous
        current_paths = set(current_fingerprints)
        previous_paths = set(previous)

        created = sorted(current_paths - previous_paths)
        modified = sorted(
            path
            for path in current_paths & previous_paths
            if previous[path] != current_fingerprints[path]
        )

        if scan_complete:
            deleted = sorted(previous_paths - current_paths)
        else:
            # Incomplete scan: cannot reliably distinguish deleted from unscanned.
            deleted = []

        changeset = ChangeSet(
            created=created,
            deleted=deleted,
            modified=modified,
            scan_complete=scan_complete,
        )
        self._last_changeset = changeset

        # Only update baseline on completed scans.
        if scan_complete:
            self._previous = dict(current_fingerprints)
            self._last_scan_at = datetime.now(UTC)

        return changeset

    def update_baseline(self, fingerprints: dict[str, str]) -> None:
        """Force-update the baseline (e.g. after restart recovery)."""
        self._previous = dict(fingerprints)
        self._last_scan_at = datetime.now(UTC)

    def snapshot_baseline(self) -> dict[str, str]:
        """Return a copy of the current baseline for persistence."""
        return dict(self._previous)

    @property
    def last_changeset(self) -> ChangeSet | None:
        return self._last_changeset
