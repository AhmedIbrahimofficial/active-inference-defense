"""Models for Part 7 — Diagnostic Decision Engine."""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DecisionAction(str, Enum):
    CONTINUE_ANALYSIS = "continue_analysis"
    REQUEST_MORE_EVIDENCE = "request_more_evidence"
    RUN_TARGETED_TESTS = "run_targeted_tests"
    RUN_REGRESSION_TESTS = "run_regression_tests"
    INSPECT_DEPENDENCY = "inspect_dependency"
    RECOMMEND_FIX = "recommend_fix"
    REQUEST_HUMAN_REVIEW = "request_human_review"
    BLOCK_AUTOMATIC_ACTION = "block_automatic_action"


class DecisionRisk(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NEGLIGIBLE = "negligible"


class Permission(str, Enum):
    AUTOMATIC = "automatic"       # No human needed
    HUMAN_APPROVAL = "human_approval"
    SYSTEM_ADMIN = "system_admin"
    READ_ONLY = "read_only"


class DiagnosticDecision(BaseModel):
    """A single decision with full trace."""
    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    action: DecisionAction
    reason: str
    input_evidence_ids: list[str] = Field(default_factory=list)
    input_hypothesis_id: str = ""
    confidence: float = 0.0
    risk: DecisionRisk = DecisionRisk.MEDIUM
    required_permission: Permission = Permission.HUMAN_APPROVAL
    preconditions: list[str] = Field(default_factory=list)
    expected_outcome: str = ""
    alternatives_considered: list[str] = Field(default_factory=list)
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class DecisionTrace(BaseModel):
    """Full audit trail for a decision sequence."""
    trace_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    decisions: list[DiagnosticDecision] = Field(default_factory=list)
    reasoning_steps: list[str] = Field(default_factory=list)
    input_summary: dict[str, Any] = Field(default_factory=dict)
    final_action: DecisionAction | None = None


class DecisionEvaluationReport(BaseModel):
    """Measures decision quality over a batch of decisions."""
    total_decisions: int = 0
    correct_decisions: int = 0
    incorrect_decisions: int = 0
    human_overrides: int = 0
    blocked_actions: int = 0
    unnecessary_test_runs: int = 0
    avg_confidence: float = 0.0
    notes: list[str] = Field(default_factory=list)
