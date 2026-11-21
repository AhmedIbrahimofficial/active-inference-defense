"""UDL Policy Store data models.

Extends the existing AISS policy models (policies/policy_models.py) with
UDL-specific decision types and audit records.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PolicyDecisionType(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    ESCALATE = "escalate"


class PolicyRequest(BaseModel):
    """A request to evaluate an action against policy."""
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    subsystem: str  # SubsystemID value
    action_type: str  # e.g., "terminate_process", "quarantine_file", "block_network"
    target: str = ""  # e.g., process path, file path, IP address
    context: dict[str, Any] = Field(default_factory=dict)  # additional context
    risk_level: str = "low"  # low, medium, high, critical
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PolicyDecision(BaseModel):
    """Result of evaluating a PolicyRequest."""
    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    request_id: str = ""
    decision: PolicyDecisionType
    reason: str = ""
    policy_ids: list[str] = Field(default_factory=list)  # which policies matched
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditRecord(BaseModel):
    """Immutable audit record for every consequential UDL action."""
    audit_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:20])
    subsystem: str
    action_type: str
    decision: str  # PolicyDecisionType value
    target: str = ""
    reason: str = ""
    risk_level: str = "low"
    actor: str = "udl_engine"
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)
