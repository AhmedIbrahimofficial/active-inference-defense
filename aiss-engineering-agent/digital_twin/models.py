"""Component identity models for the AISS Digital Twin (Module 1).

Design rules:
  - Unknown information must remain unknown — never fabricated.
  - Runtime, health, and verification states are strictly separated.
  - Every field that is evidence-based carries an Evidence list.
  - Component IDs are stable across scans (derived from path/name, not random).
  - No state is inferred from file existence alone.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# ── Enumerations ───────────────────────────────────────────────────────────────


class ComponentType(str, Enum):
    SYSTEM = "system"
    SUBSYSTEM = "subsystem"
    AGENT = "agent"
    MODULE = "module"
    SERVICE = "service"
    WORKER = "worker"
    API = "api"
    ROUTE = "route"
    FILE = "file"
    CLASS = "class"
    FUNCTION = "function"
    DATABASE = "database"
    TABLE = "table"
    CONFIG = "config"
    TEST = "test"
    DEPENDENCY = "dependency"
    PROCESS = "process"
    UNKNOWN = "unknown"


class RuntimeState(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    OBSERVED = "observed"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


class HealthState(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"
    UNKNOWN = "unknown"


class DiscoveryState(str, Enum):
    DISCOVERED = "discovered"
    PARTIALLY_ANALYZED = "partially_analyzed"
    ANALYZED = "analyzed"
    ERROR = "error"


class VerificationState(str, Enum):
    VERIFIED = "verified"
    PARTIALLY_VERIFIED = "partially_verified"
    UNVERIFIED = "unverified"
    STALE = "stale"
    FAILED = "failed"


class RelationType(str, Enum):
    CONTAINS = "contains"
    IMPORTS = "imports"
    DEPENDS_ON = "depends_on"
    CALLS = "calls"
    USES = "uses"
    EXPOSES = "exposes"
    CONNECTS_TO = "connects_to"
    TESTS = "tests"
    CONFIGURES = "configures"
    RUNS_WITH = "runs_with"
    UNKNOWN = "unknown"


# ── Core models ────────────────────────────────────────────────────────────────


class Evidence(BaseModel):
    """Provenance record for a discovered fact."""

    source: str
    description: str
    observed_at: datetime = Field(default_factory=utc_now)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    details: dict[str, Any] = Field(default_factory=dict)


class Component(BaseModel):
    """An entity in the AISS system hierarchy.

    Every field is populated only from actual discovery evidence.  Fields that
    cannot be determined remain at their default unknown/None values — they are
    never filled with fabricated data.
    """

    id: str
    """Stable deterministic identifier derived from source path + name."""

    name: str
    type: ComponentType
    parent_id: str | None = None

    source_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    language: str | None = None

    # States — strictly separated, never conflated.
    runtime_state: RuntimeState = RuntimeState.UNKNOWN
    health_state: HealthState = HealthState.UNKNOWN
    discovery_state: DiscoveryState = DiscoveryState.DISCOVERED
    verification_state: VerificationState = VerificationState.UNVERIFIED

    # Fingerprint for change detection.
    fingerprint: str | None = None

    # Timestamps — UTC.
    last_discovered: datetime = Field(default_factory=utc_now)
    last_observed: datetime | None = None
    last_verified: datetime | None = None

    # Flexible metadata and provenance.
    attributes: dict[str, Any] = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)


class Relationship(BaseModel):
    """An evidence-backed directed relationship between two components.

    Relationships are categorised by their epistemic status:
      - is_verified: directly confirmed by e.g. AST import resolution
      - is_inferred: heuristic / probabilistic relationship
    Never mark an inferred relationship as verified.
    """

    id: str
    source_id: str
    target_id: str
    type: RelationType

    is_verified: bool = False
    is_inferred: bool = False

    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence: list[Evidence] = Field(default_factory=list)
    observed_at: datetime = Field(default_factory=utc_now)


class TwinEvent(BaseModel):
    """A structured event emitted by the Digital Twin subsystem."""

    id: str
    event_type: str
    component_id: str | None = None
    severity: str = "info"
    description: str
    timestamp: datetime = Field(default_factory=utc_now)
    evidence: list[Evidence] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ComponentSummary(BaseModel):
    """Lightweight component summary for list responses."""

    id: str
    name: str
    type: ComponentType
    parent_id: str | None = None
    source_path: str | None = None
    language: str | None = None
    runtime_state: RuntimeState = RuntimeState.UNKNOWN
    health_state: HealthState = HealthState.UNKNOWN
    verification_state: VerificationState = VerificationState.UNVERIFIED
    last_discovered: datetime = Field(default_factory=utc_now)


class DiscoveryStatus(BaseModel):
    """Current state of the discovery engine."""

    is_running: bool = False
    last_scan_at: datetime | None = None
    total_files_scanned: int = 0
    total_components: int = 0
    total_relationships: int = 0
    scan_duration_ms: int = 0
    errors: list[str] = Field(default_factory=list)
    monitoring_active: bool = False
    monitoring_error: str | None = None


class SearchResult(BaseModel):
    """A single search hit."""

    component: ComponentSummary
    score: float = 1.0
    match_field: str = "name"
