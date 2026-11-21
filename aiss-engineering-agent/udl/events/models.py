"""UDL shared event schemas — UnifiedSecurityEvent and related models.

Every UDL subsystem publishes and consumes events through this schema.
The Event_Bus validates every event against these Pydantic models.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class SubsystemID(str, Enum):
    """All 10 UDL subsystem identifiers."""
    ZTAC = "ztac"
    ETD = "etd"
    DPPG = "dppg"
    NDI = "ndi"
    ISP = "isp"
    ASM = "asm"
    ATAE = "atae"
    TCE = "tce"
    DRR = "drr"
    USR = "usr"


class EventSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(str, Enum):
    # ZTAC
    ACCESS_REQUEST = "access_request"
    ACCESS_DECISION = "access_decision"
    ACCESS_DENIED = "access_denied"
    # ETD
    PROCESS_OBSERVED = "process_observed"
    FILE_OBSERVED = "file_observed"
    BEHAVIOR_FINDING = "behavior_finding"
    SENSOR_HEALTH = "sensor_health"
    # DPPG
    DATA_CLASSIFIED = "data_classified"
    INTEGRITY_MISMATCH = "integrity_mismatch"
    EXPOSURE_FINDING = "exposure_finding"
    DATA_ACCESS = "data_access"
    # NDI
    CONNECTION_OBSERVED = "connection_observed"
    DNS_OBSERVED = "dns_observed"
    NETWORK_FINDING = "network_finding"
    ENFORCEMENT_ACTION = "enforcement_action"
    # ISP
    AUTH_EVENT = "auth_event"
    SESSION_EVENT = "session_event"
    PRIVILEGE_CHANGE = "privilege_change"
    IDENTITY_FINDING = "identity_finding"
    # ASM
    INVENTORY_UPDATED = "inventory_updated"
    VULNERABILITY_FOUND = "vulnerability_found"
    CONFIG_FINDING = "config_finding"
    REMEDIATION_PLAN = "remediation_plan"
    # ATAE
    THREAT_HYPOTHESIS = "threat_hypothesis"
    THREAT_RANKED = "threat_ranked"
    # TCE
    CONTAINMENT_PLAN = "containment_plan"
    CONTAINMENT_ACTION = "containment_action"
    CONTAINMENT_VERIFIED = "containment_verified"
    CONTAINMENT_RELEASED = "containment_released"
    # DRR
    BACKUP_CREATED = "backup_created"
    BACKUP_VERIFIED = "backup_verified"
    RECOVERY_EXECUTED = "recovery_executed"
    RECOVERY_VERIFIED = "recovery_verified"
    # USR
    INCIDENT_CORRELATED = "incident_correlated"
    SECURITY_STATE_UPDATED = "security_state_updated"
    RESPONSE_WORKFLOW = "response_workflow"
    MODULE_HEALTH = "module_health"
    # Infrastructure
    EMERGENCY_STOP = "emergency_stop"
    POLICY_VIOLATION = "policy_violation"


class UnifiedSecurityEvent(BaseModel):
    """Top-level event envelope published to the Event_Bus by any UDL subsystem.

    This is the single canonical schema for all inter-subsystem communication.
    """
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_subsystem: SubsystemID
    event_type: EventType
    severity: EventSeverity = EventSeverity.INFO
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str = ""
    schema_version: str = "1.0.0"

    def to_sse(self) -> str:
        """Serialize to SSE format: event line + data line."""
        import json
        return f"event: udl_event\ndata: {json.dumps(self.model_dump(mode='json'))}\n\n"

    def to_json(self) -> str:
        """Serialize to JSON string."""
        return self.model_dump_json()


class SecurityState(BaseModel):
    """Current overall security posture of the protected device.

    Published as SSE events by the USR subsystem.
    """
    posture: str = "unknown"  # secure, elevated, critical, unknown
    active_incident_count: int = 0
    active_subsystems: list[str] = Field(default_factory=list)
    risk_level: str = "low"  # low, medium, high, critical
    last_updated: datetime = Field(default_factory=lambda: datetime.now(UTC))
    subsystem_health: dict[str, str] = Field(default_factory=dict)  # subsystem_id -> "healthy"/"degraded"/"down"

    def to_sse(self) -> str:
        """Serialize to SSE format for udl_state events."""
        import json
        return f"event: udl_state\ndata: {json.dumps(self.model_dump(mode='json'))}\n\n"


class ModuleHealthRecord(BaseModel):
    """Operational health of each UDL subsystem."""
    subsystem_id: SubsystemID
    status: str = "unknown"  # healthy, degraded, down, unknown
    last_check: datetime = Field(default_factory=lambda: datetime.now(UTC))
    sse_integration: str = "unknown"  # healthy, degraded, down — SSE bridge specific
    details: dict[str, Any] = Field(default_factory=dict)
    consecutive_failures: int = 0
