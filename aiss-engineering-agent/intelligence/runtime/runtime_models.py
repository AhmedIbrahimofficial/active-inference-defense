"""Module 2 — Structured runtime event models.

All models are Pydantic v2.  Every displayed record is traceable to its
actual source via ``source_ref``.  Confidence and freshness are explicit
fields; there is no pretending that stale data is live.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


# ── Enumerations ──────────────────────────────────────────────────────


class RuntimeEventCategory(str, Enum):
    """High-level category for a runtime event."""

    PROCESS_START = "process_start"
    PROCESS_STOP = "process_stop"
    PROCESS_CRASH = "process_crash"
    SERVICE_UP = "service_up"
    SERVICE_DOWN = "service_down"
    API_REQUEST = "api_request"
    API_RESPONSE_FAILURE = "api_response_failure"
    EXCEPTION = "exception"
    UNHANDLED_ERROR = "unhandled_error"
    TEST_FAILURE = "test_failure"
    TEST_PASS = "test_pass"
    DB_CONNECTION_FAILURE = "db_connection_failure"
    DB_QUERY_ERROR = "db_query_error"
    RESOURCE_PRESSURE = "resource_pressure"
    FILE_CHANGE = "file_change"
    BACKGROUND_JOB_FAILURE = "background_job_failure"
    BACKGROUND_JOB_SUCCESS = "background_job_success"
    CONFIG_CHANGE = "config_change"
    STARTUP = "startup"
    SHUTDOWN = "shutdown"
    HEALTH_CHECK_FAILURE = "health_check_failure"
    LOG_PATTERN = "log_pattern"
    ANOMALY = "anomaly"
    UNKNOWN = "unknown"


class RuntimeEventSeverity(str, Enum):
    """Severity level for a runtime event."""

    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    DEBUG = "debug"


class ObservationFreshness(str, Enum):
    """Data freshness classification required by Module 10."""

    LIVE = "live"            # Observed within the current monitoring cycle
    STALE = "stale"          # Observed > freshness_threshold seconds ago
    UNKNOWN = "unknown"      # Timestamp not available
    NOT_INSTRUMENTED = "not_instrumented"
    UNAVAILABLE = "unavailable"


# ── Core event model ──────────────────────────────────────────────────


class NormalizedEvent(BaseModel):
    """A normalized, enriched runtime observation.

    This is the central data unit flowing through Module 2.  Every field
    has an explicit meaning; there are no optional-without-reason fields.

    Provenance is maintained via ``source_ref`` (original log line index /
    monitor event ID / process scan timestamp).
    """

    # Identity
    event_id: str = Field(description="Stable hash of content + timestamp")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Classification
    category: RuntimeEventCategory = RuntimeEventCategory.UNKNOWN
    severity: RuntimeEventSeverity = RuntimeEventSeverity.INFO
    freshness: ObservationFreshness = ObservationFreshness.UNKNOWN

    # Source
    source: str = Field(default="", description="Component / logger name that produced this event")
    component_id: str = Field(default="", description="Stable component ID from code intelligence")
    process_id: int | None = Field(default=None, description="OS PID when available")
    service_name: str = Field(default="")

    # Content
    message: str = Field(default="")
    error_signature: str = Field(default="", description="Normalised error fingerprint for dedup")
    traceback: str = Field(default="")
    error_type: str = Field(default="", description="Exception class / error code")

    # Cross-references
    trace_id: str = Field(default="", description="Distributed trace / correlation ID")
    causal_group_id: str = Field(default="", description="Evidence group for correlated events")

    # Code mapping (populated by RuntimeCodeMapper)
    related_file: str = Field(default="")
    related_function: str = Field(default="")
    related_line: int | None = None
    code_entity_id: str = Field(default="", description="ID in KnowledgeGraph / CodeIntelligence")
    code_mapping_confidence: float = Field(default=0.0, ge=0.0, le=1.0)

    # Quality metadata
    reliability: float = Field(default=0.5, ge=0.0, le=1.0)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    # Provenance
    source_ref: str = Field(default="", description="Original record ID / line number / event ID")
    raw_text: str = Field(default="", description="Original unprocessed text (kept for audit)")

    # Extra structured data
    extra: dict[str, Any] = Field(default_factory=dict)

    @staticmethod
    def make_event_id(message: str, timestamp: datetime, source: str) -> str:
        """Deterministic event ID from content."""
        raw = f"{source}|{message[:200]}|{timestamp.isoformat()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]

    def age_seconds(self, now: datetime | None = None) -> float:
        """How old this event is relative to ``now``."""
        ref = now or datetime.now(UTC)
        delta = ref - self.timestamp.replace(tzinfo=UTC) if self.timestamp.tzinfo is None else ref - self.timestamp
        return max(0.0, delta.total_seconds())

    def to_evidence_dict(self) -> dict[str, Any]:
        """Serialize to a dict suitable for EvidenceCollector.collect_from_runtime_event()."""
        return {
            "event_id": self.event_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "source": self.source,
            "component_id": self.component_id,
            "message": self.message,
            "error_signature": self.error_signature,
            "traceback": self.traceback,
            "error_type": self.error_type,
            "related_file": self.related_file,
            "related_function": self.related_function,
            "related_line": self.related_line,
            "code_entity_id": self.code_entity_id,
            "trace_id": self.trace_id,
            "causal_group_id": self.causal_group_id,
            "reliability": self.reliability,
            "confidence": self.confidence,
            "source_ref": self.source_ref,
            "timestamp": self.timestamp.isoformat(),
        }


# ── Process / service info ────────────────────────────────────────────


class ProcessInfo(BaseModel):
    """Snapshot of a running OS process."""

    pid: int
    name: str
    status: str = "unknown"       # running, sleeping, zombie, dead
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    create_time: datetime | None = None
    command_line: list[str] = Field(default_factory=list)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ServiceInfo(BaseModel):
    """State of an internal AISS service endpoint."""

    service_id: str
    name: str
    host: str = "127.0.0.1"
    port: int = 0
    is_alive: bool = False
    last_check: datetime = Field(default_factory=lambda: datetime.now(UTC))
    response_time_ms: float | None = None
    error: str = ""
    freshness: ObservationFreshness = ObservationFreshness.UNKNOWN


# ── Correlation ───────────────────────────────────────────────────────


class CorrelationGroup(BaseModel):
    """A set of events believed to share a common cause.

    Correlation is determined by explicit IDs (trace_id, causal_group_id)
    and temporal proximity — NOT assumed from time alone.
    """

    group_id: str
    events: list[str] = Field(default_factory=list, description="event_id list")
    correlation_basis: str = Field(
        default="",
        description="Why these events were grouped: trace_id / temporal+signature / explicit"
    )
    primary_event_id: str = Field(default="", description="Most informative event in group")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# ── Anomaly ───────────────────────────────────────────────────────────


class AnomalyType(str, Enum):
    ERROR_RATE_SPIKE = "error_rate_spike"
    LATENCY_ANOMALY = "latency_anomaly"
    RESOURCE_ANOMALY = "resource_anomaly"
    REPEATED_FAILURE = "repeated_failure"
    FREQUENCY_CHANGE = "frequency_change"
    BASELINE_DEVIATION = "baseline_deviation"
    NEW_ERROR_TYPE = "new_error_type"


class AnomalyReport(BaseModel):
    """An anomaly detected in runtime observations."""

    anomaly_id: str
    anomaly_type: AnomalyType
    description: str
    affected_component: str = ""
    metric_name: str = ""
    baseline_value: float | None = None
    observed_value: float | None = None
    deviation_factor: float | None = None     # observed / baseline
    related_event_ids: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    is_confirmed: bool = False
    notes: str = ""


# ── Snapshot / observation ────────────────────────────────────────────


class RuntimeObservation(BaseModel):
    """A single observation cycle result from RuntimeObserver."""

    observation_id: str
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    processes: list[ProcessInfo] = Field(default_factory=list)
    services: list[ServiceInfo] = Field(default_factory=list)
    new_events: list[NormalizedEvent] = Field(default_factory=list)
    anomalies: list[AnomalyReport] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list, description="Observation errors (not runtime errors)")
    duration_ms: int = 0


class RuntimeSnapshot(BaseModel):
    """Full runtime state summary for Module 10 Digital Twin."""

    snapshot_id: str
    taken_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    freshness: ObservationFreshness = ObservationFreshness.UNKNOWN

    # Process state
    running_processes: list[ProcessInfo] = Field(default_factory=list)
    services: list[ServiceInfo] = Field(default_factory=list)

    # Recent event summary
    recent_event_count: int = 0
    recent_error_count: int = 0
    recent_critical_count: int = 0
    active_anomalies: list[AnomalyReport] = Field(default_factory=list)

    # Correlation summary
    active_correlation_groups: int = 0

    # Time window
    window_seconds: int = 300

    # Module health
    module_errors: list[str] = Field(default_factory=list)


# ── Metric baseline (for anomaly detection) ───────────────────────────


class MetricBaseline(BaseModel):
    """Running statistical baseline for a named metric.

    Uses Welford's online algorithm for mean/variance — no stored history.
    """

    metric_name: str
    component_id: str = ""
    n: int = 0
    mean: float = 0.0
    m2: float = 0.0           # Welford's M2 (sum of squared deviations)
    min_value: float = float("inf")
    max_value: float = float("-inf")
    last_updated: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def variance(self) -> float:
        return self.m2 / self.n if self.n > 1 else 0.0

    @property
    def std_dev(self) -> float:
        import math
        return math.sqrt(self.variance)

    def update(self, value: float) -> None:
        """Welford online update."""
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        delta2 = value - self.mean
        self.m2 += delta * delta2
        self.min_value = min(self.min_value, value)
        self.max_value = max(self.max_value, value)
        self.last_updated = datetime.now(UTC)

    def z_score(self, value: float) -> float | None:
        """Z-score of value relative to baseline.  None if insufficient data."""
        if self.n < 5 or self.std_dev < 1e-9:
            return None
        return (value - self.mean) / self.std_dev
