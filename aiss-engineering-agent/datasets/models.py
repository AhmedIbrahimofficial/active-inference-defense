"""Unified dataset record schema and quality models.

All datasets normalize into DatasetRecord objects.
Unknown fields are kept nullable — never fabricated.
"""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DatasetName(str, Enum):
    BUGSINPY = "bugsinpy"
    BUGSJS = "bugsjs"
    CODESEARCHNET = "codesearchnet"
    DEFECTS4J = "defects4j"
    MANYSSTUBS4J = "manysstubs4j"
    BIGVUL = "bigvul"
    SWEBENCH = "swebench"
    SYNTHETIC = "synthetic"


class QualityStatus(str, Enum):
    UNKNOWN = "unknown"
    VALID = "valid"
    INVALID = "invalid"
    DUPLICATE = "duplicate"
    MISSING_SOURCE = "missing_source"
    MISSING_PATCH = "missing_patch"
    MISSING_TESTS = "missing_tests"
    UNSUPPORTED_LANGUAGE = "unsupported_language"
    EXTRACTION_FAILED = "extraction_failed"


class DatasetRecord(BaseModel):
    """Unified schema for all extracted dataset records."""

    record_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    dataset_name: DatasetName
    dataset_version: str = ""
    language: str = ""               # python|javascript|typescript|java|c|...

    repository: str = ""              # e.g. "pallets/flask"
    commit_before: str = ""           # buggy revision
    commit_after: str = ""            # fixed revision

    bug_id: str = ""                  # dataset-specific bug identifier
    issue_description: str = ""

    buggy_source: str = ""             # source code at buggy revision (relevant file)
    fixed_source: str = ""             # source code at fixed revision
    patch: str = ""                    # diff between buggy and fixed

    failing_tests: list[str] = Field(default_factory=list)
    passing_tests: list[str] = Field(default_factory=list)
    execution_logs: str = ""

    source_locations: list[str] = Field(default_factory=list)  # file:line ranges

    labels: dict[str, Any] = Field(default_factory=dict)  # dataset-specific labels
    license: str = ""
    provenance: str = ""                # how this record was extracted
    quality_status: QualityStatus = QualityStatus.UNKNOWN

    # Synthetic data flag
    is_synthetic: bool = False

    # Ground truth (for synthetic data)
    expected_root_cause: str = ""
    expected_diagnosis: str = ""


class ManifestEntry(BaseModel):
    """Entry in the dataset manifest — describes what to acquire."""

    dataset_name: DatasetName
    enabled: bool = True
    source_url: str = ""
    source_type: str = ""              # git|http|huggingface|local
    version: str = ""
    commit_or_tag: str = ""
    max_records: int = 0               # 0 = unlimited
    max_size_mb: int = 0               # 0 = unlimited
    languages: list[str] = Field(default_factory=list)
    license: str = ""
    priority: int = 0                  # higher = more important
    notes: str = ""


class DatasetQualityReport(BaseModel):
    """Quality evaluation for a dataset extraction."""

    dataset_name: str
    total_records: int = 0
    valid_records: int = 0
    invalid_records: int = 0
    duplicate_records: int = 0
    missing_source_files: int = 0
    missing_patches: int = 0
    missing_test_cases: int = 0
    unsupported_languages: int = 0
    extraction_failures: int = 0
    license_status: str = ""
    quality_score: float = 1.0
    notes: list[str] = Field(default_factory=list)


class DataLeakageCheck(BaseModel):
    """Result of data leakage prevention check."""

    has_leakage: bool = False
    leakage_type: str = ""             # repository_overlap|time_overlap|label_overlap
    affected_records: list[str] = Field(default_factory=list)
    recommendation: str = ""
