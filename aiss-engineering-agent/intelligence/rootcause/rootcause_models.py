"""Models for Part 5 — Root Cause Reasoning Engine."""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DiagnosisStatus(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    INCONCLUSIVE = "inconclusive"


class HypothesisStatus(str, Enum):
    ACTIVE = "active"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


class FaultLocalizationScore(BaseModel):
    """Spectrum-based fault localization result for one code location."""
    entity_id: str
    file_path: str
    line_range: str = ""             # e.g. "42-57"
    ochiai_score: float = 0.0        # 0-1
    tarantula_score: float = 0.0     # 0-1
    jaccard_score: float = 0.0       # 0-1
    combined_score: float = 0.0      # weighted combination
    failed_executions: int = 0       # ef: failed tests that execute this location
    passed_executions: int = 0       # ep: passed tests that execute this location
    total_failed: int = 0            # total failed tests
    total_passed: int = 0            # total passed tests
    is_suspicious: bool = False
    reasoning: str = ""

    # Reminder: suspicious ≠ proven cause
    _note: str = "High suspicion score does not prove root cause."


class RootCauseHypothesis(BaseModel):
    """An extended hypothesis for root cause analysis."""
    hypothesis_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    description: str
    candidate_location: str = ""     # file:line
    source_entity_id: str = ""       # entity that likely contains the bug

    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    causal_relationships: list[str] = Field(default_factory=list)

    prior: float = 0.5
    posterior: float = 0.5
    confidence_band: str = "MEDIUM"
    status: HypothesisStatus = HypothesisStatus.ACTIVE

    fault_localization_score: float = 0.0
    experiment_suggestions: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class DiagnosticExperiment(BaseModel):
    """A suggested low-risk diagnostic experiment."""
    experiment_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    experiment_type: str = ""        # run_test, inspect_input_output, compare_revisions, etc.
    description: str = ""
    target_entity: str = ""
    target_test: str = ""
    distinguishes_hypotheses: list[str] = Field(default_factory=list)
    expected_outcome: str = ""
    risk: str = "low"               # low|medium|high
    is_destructive: bool = False


class RootCauseReport(BaseModel):
    """Full root cause analysis report."""
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    status: DiagnosisStatus = DiagnosisStatus.INCONCLUSIVE
    top_hypothesis: RootCauseHypothesis | None = None
    all_hypotheses: list[RootCauseHypothesis] = Field(default_factory=list)
    fault_localization: list[FaultLocalizationScore] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    suggested_experiments: list[DiagnosticExperiment] = Field(default_factory=list)
    reasoning_trace: list[str] = Field(default_factory=list)
    confidence: float = 0.0

    # Verification criteria for CONFIRMED status
    verification_criteria: list[str] = Field(default_factory=list)
    meets_verification_criteria: bool = False

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()
