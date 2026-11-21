"""Module 4 — Repair Policy & Permission Engine models."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PermissionLevel(str, Enum):
    READ_ONLY = "read_only"
    ASSISTED = "assisted"
    CONTROLLED_AUTO = "controlled_auto"
    RESTRICTED = "restricted"


class PolicyDecisionType(str, Enum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    HOLD = "hold"
    REJECT = "reject"


class PolicyViolationType(str, Enum):
    PROTECTED_PATH = "protected_path"
    RISK_TOO_HIGH = "risk_too_high"
    PERMISSION_INSUFFICIENT = "permission_insufficient"
    SECURITY_SENSITIVE = "security_sensitive"
    CONCURRENT_MODIFICATION = "concurrent_modification"
    UNVALIDATED_PATCH = "unvalidated_patch"
    POLICY_BYPASS_ATTEMPT = "policy_bypass_attempt"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class PolicyDecision(BaseModel):
    """Result of evaluating a repair action against policy."""
    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    decision: PolicyDecisionType
    reason: str = ""
    violations: list[PolicyViolationType] = Field(default_factory=list)
    required_approver: str = "human"
    risk_level: str = ""
    risk_score: float = 0.0
    affected_protected_paths: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


class ApprovalRequest(BaseModel):
    """An approval request for a repair operation."""
    approval_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    plan_id: str = ""
    incident_id: str = ""
    operation: str = ""
    reason: str = ""
    risk_explanation: str = ""
    affected_resources: list[str] = Field(default_factory=list)
    approver_identity: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    resolved_at: datetime | None = None
    resolution_note: str = ""


class AuditRecord(BaseModel):
    """Immutable audit record for every policy decision."""
    audit_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:20])
    plan_id: str = ""
    operation: str = ""
    decision: PolicyDecisionType
    violations: list[str] = Field(default_factory=list)
    affected_files: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    actor: str = "aiss_engine"
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)
