"""Models for Part 6 — Engineering Memory."""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class MemoryCategory(str, Enum):
    CODE = "code"
    FAILURE = "failure"
    ROOT_CAUSE = "root_cause"
    FIX = "fix"
    DEPENDENCY = "dependency"
    TEST = "test"
    REASONING = "reasoning"


class VerificationState(str, Enum):
    UNVERIFIED = "unverified"
    REPRODUCED = "reproduced"
    VERIFIED = "verified"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"


class EngineeringMemoryRecord(BaseModel):
    """A single engineering memory record."""

    memory_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    category: MemoryCategory
    description: str
    source_file: str = ""
    source_entity_id: str = ""
    content_hash: str = ""          # for dedup

    # What was observed
    error_signature: str = ""       # normalized error fingerprint
    error_type: str = ""
    traceback_hash: str = ""

    # What was concluded
    root_cause_id: str = ""
    root_cause_description: str = ""
    fix_description: str = ""
    fix_succeeded: bool = False

    # Evidence
    evidence_ids: list[str] = Field(default_factory=list)
    supporting_tests: list[str] = Field(default_factory=list)

    # Verification
    verification_state: VerificationState = VerificationState.UNVERIFIED
    verification_evidence: str = ""
    feedback_source: str = ""       # "human"|"test_pass"|"automated"
    verified_at: str = ""

    # Versioning
    source_revision: str = ""
    created_at: str = ""
    updated_at: str = ""
    version: int = 1
    superseded_by: str = ""

    # Quality protection
    is_synthetic: bool = False
    provenance: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class MemorySearchResult(BaseModel):
    """A ranked memory retrieval result."""
    memory_id: str
    category: str
    description: str
    score: float
    match_type: str = ""    # exact_hash|error_pattern|entity_match|similarity


class MemoryEvaluationReport(BaseModel):
    """Evaluation of whether memory improves diagnosis."""
    total_memories: int = 0
    verified_memories: int = 0
    unverified_memories: int = 0
    rejected_memories: int = 0
    retrieval_hit_rate: float = 0.0     # fraction of queries with ≥1 result
    avg_result_score: float = 0.0
    duplicate_count: int = 0
    stale_count: int = 0
    quality_score: float = 1.0
    notes: list[str] = Field(default_factory=list)
