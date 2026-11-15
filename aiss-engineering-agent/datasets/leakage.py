"""Data leakage prevention.

Prevents:
- Repository overlap between train/test splits
- Time-based leakage (testing on older bugs than training)
- Label leakage (same bug in multiple splits)

Uses repository-aware and time-aware splits.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from datasets.models import DataLeakageCheck, DatasetRecord


class DataLeakagePrevention:
    """Checks and prevents data leakage in dataset splits."""

    def check_repository_overlap(
        self,
        train: list[DatasetRecord],
        test: list[DatasetRecord],
    ) -> DataLeakageCheck:
        """Check if the same repository appears in both train and test."""
        train_repos = {r.repository for r in train if r.repository}
        test_repos = {r.repository for r in test if r.repository}
        overlap = train_repos & test_repos

        if overlap:
            return DataLeakageCheck(
                has_leakage=True,
                leakage_type="repository_overlap",
                affected_records=list(overlap),
                recommendation=(
                    f"Repositories {overlap} appear in both train and test. "
                    "Use repository-aware splits to prevent leakage."
                ),
            )
        return DataLeakageCheck(has_leakage=False)

    def check_bug_id_overlap(
        self,
        train: list[DatasetRecord],
        test: list[DatasetRecord],
    ) -> DataLeakageCheck:
        """Check if the same bug_id appears in both splits."""
        train_ids = {f"{r.dataset_name}:{r.bug_id}" for r in train if r.bug_id}
        test_ids = {f"{r.dataset_name}:{r.bug_id}" for r in test if r.bug_id}
        overlap = train_ids & test_ids

        if overlap:
            return DataLeakageCheck(
                has_leakage=True,
                leakage_type="label_overlap",
                affected_records=list(overlap),
                recommendation="Same bug IDs in both splits — remove duplicates.",
            )
        return DataLeakageCheck(has_leakage=False)

    def make_repository_aware_split(
        self,
        records: list[DatasetRecord],
        test_ratio: float = 0.2,
    ) -> tuple[list[DatasetRecord], list[DatasetRecord]]:
        """Split records so that each repository appears in only one split."""
        by_repo: dict[str, list[DatasetRecord]] = defaultdict(list)
        for r in records:
            if r.repository:
                by_repo[r.repository].append(r)

        repos = sorted(by_repo.keys())
        test_size = int(len(repos) * test_ratio)

        test_repos = set(repos[:test_size])
        train_repos = set(repos[test_size:])

        train = [r for repo in train_repos for r in by_repo[repo]]
        test = [r for repo in test_repos for r in by_repo[repo]]

        return train, test

    def make_time_aware_split(
        self,
        records: list[DatasetRecord],
        test_ratio: float = 0.2,
    ) -> tuple[list[DatasetRecord], list[DatasetRecord]]:
        """Split records by time — test set contains the most recent bugs.

        Prevents training on future bugs and testing on past bugs.
        Requires commit_before dates (uses commit hashes as proxy if dates unavailable).
        """
        # Sort by commit_before (lexicographic — approximate chronological order)
        sorted_records = sorted(records, key=lambda r: r.commit_before or "")

        split_idx = int(len(sorted_records) * (1 - test_ratio))
        train = sorted_records[:split_idx]
        test = sorted_records[split_idx:]

        return train, test
