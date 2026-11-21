"""Module 8 — Engineering Memory & Learning Engine models.

Extends the existing EngineeringMemoryRepository (Module 1 Part 6).
Does NOT create a duplicate memory system.

This module adds:
  - Error signature intelligence (normalize and dedup across incidents)
  - Similarity retrieval (find past cases by signature, file, dependency)
  - Learning from outcomes (strategy effectiveness tracking)
  - Knowledge quality (provenance, confidence, versioning, supersession)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class LearningOutcome(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILURE = "failure"
    ROLLED_BACK = "rolled_back"
    UNKNOWN = "unknown"


class ErrorSignatureRecord(BaseModel):
    """A normalized error signature with occurrence history."""
    signature_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    signature_hash: str = ""         # stable hash for dedup
    error_type: str = ""
    error_message_pattern: str = ""
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    occurrence_count: int = 1
    affected_files: list[str] = Field(default_factory=list)
    related_incidents: list[str] = Field(default_factory=list)


class RepairOutcomeRecord(BaseModel):
    """Record of a repair attempt and its outcome."""
    outcome_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    plan_id: str = ""
    incident_id: str = ""
    strategy_type: str = ""
    error_signature: str = ""
    affected_files: list[str] = Field(default_factory=list)
    patch_id: str = ""
    validation_verdict: str = ""
    outcome: LearningOutcome = LearningOutcome.UNKNOWN
    confidence_before: float = 0.0
    confidence_after: float = 0.0
    rolled_back: bool = False
    rollback_reason: str = ""
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    notes: str = ""


class StrategyEffectiveness(BaseModel):
    """Running effectiveness score for a repair strategy type."""
    strategy_type: str
    total_attempts: int = 0
    successes: int = 0
    failures: int = 0
    rollbacks: int = 0
    success_rate: float = 0.0
    last_updated: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def update(self, outcome: LearningOutcome) -> None:
        self.total_attempts += 1
        if outcome == LearningOutcome.SUCCESS:
            self.successes += 1
        elif outcome == LearningOutcome.FAILURE:
            self.failures += 1
        elif outcome == LearningOutcome.ROLLED_BACK:
            self.rollbacks += 1
        self.success_rate = self.successes / max(1, self.total_attempts)
        self.last_updated = datetime.now(UTC)


class SimilarCaseMatch(BaseModel):
    """A similar historical case retrieved for current diagnosis."""
    match_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    memory_id: str = ""
    score: float = 0.0
    match_basis: str = ""     # "error_signature" | "file_path" | "dependency" | "fts"
    description: str = ""
    fix_description: str = ""
    fix_succeeded: bool | None = None
    error_signature: str = ""
    affected_files: list[str] = Field(default_factory=list)
