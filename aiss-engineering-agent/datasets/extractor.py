"""Base dataset extraction framework.

Each dataset extractor:
1. Inspects the source (URL, license, size) before downloading
2. Downloads only required files — checks size before download
3. Verifies checksums where available
4. Extracts safely — never executes untrusted code
5. Normalizes into DatasetRecord objects
6. Validates and removes duplicates
7. Generates a quality report

Never executes downloaded repository code during extraction.
Uses safe extraction (zipfile/tarfile with path checks).
"""

from __future__ import annotations

import hashlib
import logging
import zipfile
from pathlib import Path
from typing import Any

from datasets.models import DatasetName, DatasetQualityReport, DatasetRecord, QualityStatus

logger = logging.getLogger(__name__)


class DatasetExtractor:
    """Base class for dataset extractors.

    Subclasses implement:
        - inspect_source() → check size, license, relevance before download
        - download() → download only required files
        - extract() → parse and normalize records
        - validate() → check for missing fields, duplicates
    """

    def __init__(self, data_dir: Path, dataset_name: DatasetName) -> None:
        self.data_dir = Path(data_dir)
        self.dataset_name = dataset_name
        self.raw_dir = self.data_dir / "raw" / dataset_name.value
        self.extracted_dir = self.data_dir / "extracted" / dataset_name.value
        self.processed_dir = self.data_dir / "processed" / dataset_name.value
        self.reports_dir = self.data_dir / "reports"

    def inspect_source(self) -> dict[str, Any]:
        """Check source metadata before downloading.

        Returns dict with: url, estimated_size_mb, license, available, notes.
        Must be overridden by subclass.
        """
        raise NotImplementedError

    def download(self, max_size_mb: int = 0) -> Path:
        """Download dataset files. Returns path to downloaded data.

        MUST check size before downloading.
        MUST NOT download if size exceeds max_size_mb (when > 0).
        Must be overridden by subclass.
        """
        raise NotImplementedError

    def extract(self, source_path: Path) -> list[DatasetRecord]:
        """Parse and normalize records from downloaded data.

        Must be overridden by subclass.
        """
        raise NotImplementedError

    def validate(self, records: list[DatasetRecord]) -> tuple[list[DatasetRecord], DatasetQualityReport]:
        """Validate records and generate quality report."""
        report = DatasetQualityReport(dataset_name=self.dataset_name.value)
        report.total_records = len(records)

        seen_hashes: dict[str, str] = {}  # content_hash → record_id
        valid: list[DatasetRecord] = []

        for record in records:
            # Check for duplicates
            content_key = f"{record.repository}:{record.commit_before}:{record.bug_id}"
            if content_key in seen_hashes:
                report.duplicate_records += 1
                record.quality_status = QualityStatus.DUPLICATE
                continue
            seen_hashes[content_key] = record.record_id

            # Check for missing source
            if not record.buggy_source and not record.repository:
                report.missing_source_files += 1
                record.quality_status = QualityStatus.MISSING_SOURCE
                continue

            # Check for missing patch
            if not record.patch and not record.fixed_source:
                report.missing_patches += 1
                record.quality_status = QualityStatus.MISSING_PATCH

            # Check for missing tests
            if not record.failing_tests and not record.passing_tests:
                report.missing_test_cases += 1
                record.quality_status = QualityStatus.MISSING_TESTS

            # Mark as valid
            if record.quality_status == QualityStatus.UNKNOWN:
                record.quality_status = QualityStatus.VALID
                report.valid_records += 1
                valid.append(record)
            else:
                report.invalid_records += 1

        # Calculate quality score
        if report.total_records > 0:
            report.quality_score = round(
                report.valid_records / report.total_records, 3
            )

        return valid, report

    # ── Safe extraction helpers ────────────────────────────────────────

    @staticmethod
    def safe_extract_zip(zip_path: Path, dest: Path, max_files: int = 10000) -> list[Path]:
        """Extract a zip file safely.

        Checks:
        - No path traversal (no .. in names)
        - No absolute paths
        - Limits number of files extracted
        """
        dest.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []

        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if len(extracted) >= max_files:
                    logger.warning("Reached max_files limit (%d) — stopping extraction", max_files)
                    break

                name = info.filename
                # Prevent path traversal
                if ".." in name or name.startswith("/"):
                    logger.warning("Skipping unsafe path: %s", name)
                    continue

                target = dest / name
                # Ensure target is under dest
                try:
                    target.resolve().relative_to(dest.resolve())
                except ValueError:
                    logger.warning("Skipping path outside dest: %s", name)
                    continue

                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(name))
                    extracted.append(target)

        return extracted

    @staticmethod
    def compute_checksum(path: Path) -> str:
        """Compute SHA-256 checksum of a file."""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def check_disk_space(path: Path, required_mb: int) -> bool:
        """Check if there's enough disk space."""
        try:
            import shutil
            total, used, free = shutil.disk_usage(path)
            free_mb = free // (1024 * 1024)
            return free_mb >= required_mb
        except Exception:
            return True  # Assume OK if we can't check
