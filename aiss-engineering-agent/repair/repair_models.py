"""Module 3 — Repair Planner data models.

All models are Pydantic v2.  Every repair plan is traceable to its
incident, root cause, and evidence chain.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RepairStatus(str, Enum):
    PENDING = "pending"
    INVESTIGATING = "investigating"
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    CANCELLED = "cancelled"


class RepairRiskLevel(str, Enum):
    NEGLIGIBLE = "negligible"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RepairStrategyType(str, Enum):
    BUG_FIX = "bug_fix"
    EXCEPTION_HANDLING = "exception_handling"
    MISSING_VALIDATION = "missing_validation"
    INCORRECT_LOGIC = "incorrect_logic"
    TYPE_FIX = "type_fix"
    DEPENDENCY_CORRECTION = "dependency_correction"
    API_COMPATIBILITY = "api_compatibility"
    PERFORMANCE_IMPROVEMENT = "performance_improvement"
    SAFE_REFACTOR = "safe_refactor"
    CONFIGURATION_FIX = "configuration_fix"
    UNKNOWN = "unknown"


class AffectedEntity(BaseModel):
    """A code entity affected by a repair."""
    entity_id: str = ""
    file_path: str = ""
    entity_type: str = ""   # file, function, class, module
    name: str = ""
    change_description: str = ""


class RepairStrategy(BaseModel):
    """One possible repair strategy."""
    strategy_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    strategy_type: RepairStrategyType = RepairStrategyType.UNKNOWN
    title: str = ""
    description: str = ""
    rationale: str = ""
    affected_files: list[str] = Field(default_factory=list)
    affected_entities: list[AffectedEntity] = Field(default_factory=list)
    expected_outcome: str = ""
    potential_side_effects: list[str] = Field(default_factory=list)
    required_tests: list[str] = Field(default_factory=list)
    rollback_approach: str = ""
    risk_level: RepairRiskLevel = RepairRiskLevel.MEDIUM
    risk_score: float = Field(default=0.5, ge=0.0, le=1.0)
    risk_factors: dict[str, float] = Field(default_factory=dict)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    estimated_lines_changed: int = 0
    is_reversible: bool = True
    requires_restart: bool = False


class RepairPlan(BaseModel):
    """A complete structured repair plan.

    Traceable from incident → root cause → strategy → affected files → tests.
    """
    plan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str = ""
    root_cause_id: str = ""
    root_cause_description: str = ""
    root_cause_confidence: float = 0.0

    # Evidence references
    evidence_ids: list[str] = Field(default_factory=list)
    evidence_summary: str = ""

    # Strategies
    strategies: list[RepairStrategy] = Field(default_factory=list)
    recommended_strategy_id: str = ""

    # Scope
    affected_files: list[str] = Field(default_factory=list)
    affected_components: list[str] = Field(default_factory=list)
    dependency_risk: str = ""

    # Overall risk
    overall_risk_level: RepairRiskLevel = RepairRiskLevel.MEDIUM
    overall_risk_score: float = Field(default=0.5, ge=0.0, le=1.0)

    # Approval
    requires_approval: bool = True
    approval_reason: str = ""

    # Tests
    required_tests: list[str] = Field(default_factory=list)
    regression_test_scope: str = "affected"   # affected | full | none

    # State
    status: RepairStatus = RepairStatus.PENDING
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Metadata
    planner_version: str = "3.0.0"
    uncertainty_flags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def plan_hash(self) -> str:
        raw = f"{self.incident_id}:{self.root_cause_id}:{self.recommended_strategy_id}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def recommended_strategy(self) -> RepairStrategy | None:
        for s in self.strategies:
            if s.strategy_id == self.recommended_strategy_id:
                return s
        return self.strategies[0] if self.strategies else None
