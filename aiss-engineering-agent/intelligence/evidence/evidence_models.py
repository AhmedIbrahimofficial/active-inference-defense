"""Unified evidence record schema for Part 3.

Every piece of evidence from any source (logs, tests, static analysis,
runtime events, git diffs, etc.) is normalized into an EvidenceRecord.
Evidence is NEVER silently discarded — unknown fields are kept as raw_reference.
"""

from __future__ import annotations

import hashlib
import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceDirection(str, Enum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    NEUTRAL = "neutral"


class EvidenceSourceType(str, Enum):
    PYTHON_TRACEBACK = "python_traceback"
    NODEJS_ERROR = "nodejs_error"
    TEST_FAILURE = "test_failure"
    TEST_PASS = "test_pass"
    TEST_EXECUTION_REPORT = "test_execution_report"
    STATIC_ANALYSIS = "static_analysis"
    CODE_INTELLIGENCE = "code_intelligence"
    COVERAGE_REPORT = "coverage_report"
    DEPENDENCY_ANALYSIS = "dependency_analysis"
    RUNTIME_OBSERVATION = "runtime_observation"
    RUNTIME_TELEMETRY = "runtime_telemetry"
    MONITOR_EVENT = "monitor_event"
    APPLICATION_LOG = "application_log"
    DATABASE_ERROR = "database_error"
    API_RESPONSE = "api_response"
    GIT_CHANGE = "git_change"
    BUILD_FAILURE = "build_failure"
    SECURITY_SCAN = "security_scan"
    SYNTHETIC = "synthetic"
    UNKNOWN = "unknown"


class EvidenceReliability(str, Enum):
    """Reliability of the evidence source, independent of its strength."""
    VERIFIED = "verified"       # Independently confirmed
    HIGH = "high"               # Direct, fresh, reproducible
    MEDIUM = "medium"           # Indirect or once-observed
    LOW = "low"                 # Stale, unconfirmed, or derived
    UNKNOWN = "unknown"


class CorrelationStatus(str, Enum):
    INDEPENDENT = "independent"
    CORRELATED = "correlated"      # Same underlying event
    DUPLICATE = "duplicate"        # Identical content hash
    UNKNOWN = "unknown"


class EvidenceRecord(BaseModel):
    """Canonical normalized evidence record."""

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    source_event_id: str = ""       # ID of the originating event (for correlation)
    repository_id: str = ""
    scan_id: str = ""
    analysis_id: str = ""

    source_type: EvidenceSourceType = EvidenceSourceType.UNKNOWN
    evidence_type: str = ""         # human label: "test_failure", "exception", etc.

    source_file: str = ""
    source_location: str = ""       # file:line or URL
    observed_at: str = ""           # ISO timestamp
    collected_at: str = ""          # ISO timestamp

    causal_group_id: str = ""       # Links correlated observations
    correlation_group: str = ""     # Broader grouping

    content_hash: str = ""          # SHA-256 of normalized payload
    direction: EvidenceDirection = EvidenceDirection.NEUTRAL
    reliability: EvidenceReliability = EvidenceReliability.UNKNOWN
    strength: float = 0.5           # 0-1, independent of reliability

    provenance: str = ""            # How it was collected
    raw_reference: str = ""         # Original text/JSON (never discarded)
    normalized_payload: dict[str, Any] = Field(default_factory=dict)

    quality_flags: list[str] = Field(default_factory=list)
    # e.g. "stale", "duplicate", "missing_location", "conflicting_timestamp"

    def compute_content_hash(self) -> str:
        """Compute and store content hash from normalized payload."""
        raw = str(sorted(self.normalized_payload.items()))
        h = hashlib.sha256(raw.encode()).hexdigest()[:16]
        self.content_hash = h
        return h


class EvidenceRelationship(BaseModel):
    """A typed relationship between two evidence records or entities."""

    relationship_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    source_evidence_id: str
    target_evidence_id: str = ""
    entity_id: str = ""             # If linking evidence to a code/knowledge entity
    relationship_type: str = ""     # see RELATIONSHIP_TYPES below
    confidence: float = 1.0
    reasoning: str = ""

    # Valid types:
    # SUPPORTS_HYPOTHESIS, CONTRADICTS_HYPOTHESIS
    # DERIVED_FROM, CORRELATED_WITH, CAUSED_BY_CANDIDATE
    # OBSERVED_IN, REPRODUCED_BY, VERIFIED_BY


class EvidenceConflict(BaseModel):
    """Detected conflict between two evidence records."""

    conflict_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    evidence_id_a: str
    evidence_id_b: str
    conflict_type: str = ""         # duplicate|contradiction|timestamp|reliability
    description: str = ""
    severity: str = "medium"        # low|medium|high


class EvidenceQualityReport(BaseModel):
    """Quality summary for a batch of evidence records."""

    total_records: int = 0
    valid_records: int = 0
    duplicate_records: int = 0
    stale_records: int = 0
    missing_location: int = 0
    missing_provenance: int = 0
    conflicting_timestamps: int = 0
    unreliable_sources: int = 0
    conflicts: list[EvidenceConflict] = Field(default_factory=list)
    quality_score: float = 1.0      # 0-1
