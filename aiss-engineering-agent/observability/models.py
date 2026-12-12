"""Validated records stored by the Unified Observability Layer."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class RecordModel(BaseModel):
    model_config = ConfigDict(extra="ignore", validate_assignment=True)


class LogRecord(RecordModel):
    log_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=utcnow)
    component_id: str = Field(default="", max_length=200)
    component_name: str = Field(default="", max_length=300)
    event_id: str = Field(default="", max_length=200)
    severity: Literal["debug", "info", "warning", "error", "critical"] = "info"
    operation_id: str = Field(default="", max_length=200)
    trace_id: str = Field(default="", max_length=200)
    span_id: str = Field(default="", max_length=200)
    event_type: str = Field(default="log", max_length=200)
    message: str = Field(default="", max_length=16000)
    error_details: str = Field(default="", max_length=16000)
    context: dict[str, Any] = Field(default_factory=dict)
    source_ref: str = Field(default="", max_length=1000)
    subsystem_refs: list[str] = Field(default_factory=list, max_length=50)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: Any) -> Any:
        return str(value).strip().lower()


class MetricSample(RecordModel):
    metric_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=utcnow)
    name: str = Field(min_length=1, max_length=200)
    value: float = Field(allow_inf_nan=False)
    unit: str = Field(default="", max_length=50)
    component_id: str = Field(default="", max_length=200)
    metric_type: Literal["gauge", "counter"] = "gauge"
    labels: dict[str, Any] = Field(default_factory=dict)
    source_ref: str = Field(default="", max_length=1000)


class SpanRecord(RecordModel):
    span_id: str = Field(min_length=1, max_length=200)
    trace_id: str = Field(min_length=1, max_length=200)
    parent_span_id: str = Field(default="", max_length=200)
    operation_id: str = Field(default="", max_length=200)
    component_id: str = Field(default="", max_length=200)
    name: str = Field(min_length=1, max_length=500)
    kind: Literal["api", "internal", "worker", "database", "event", "agent"] = "internal"
    start_time: datetime = Field(default_factory=utcnow)
    end_time: datetime = Field(default_factory=utcnow)
    duration_ms: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    status: Literal["ok", "error", "unset"] = "unset"
    error: str = Field(default="", max_length=16000)
    attributes: dict[str, Any] = Field(default_factory=dict)


class EventRecord(RecordModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()), max_length=200)
    timestamp: datetime = Field(default_factory=utcnow)
    received_at: datetime = Field(default_factory=utcnow)
    source: str = Field(default="", max_length=300)
    event_type: str = Field(min_length=1, max_length=300)
    severity: Literal["debug", "info", "warning", "error", "critical"] = "info"
    correlation_id: str = Field(default="", max_length=200)
    trace_id: str = Field(default="", max_length=200)
    operation_id: str = Field(default="", max_length=200)
    component_id: str = Field(default="", max_length=200)
    payload: dict[str, Any] = Field(default_factory=dict)
    source_ref: str = Field(default="", max_length=1000)
    schema_version: str = Field(default="1.0.0", max_length=50)

    @field_validator("event_id", mode="before")
    @classmethod
    def ensure_event_id(cls, value: Any) -> str:
        return str(value or "").strip() or str(uuid.uuid4())

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: Any) -> Any:
        normalized = str(value).strip().lower()
        return {"warn": "warning", "fatal": "critical", "low": "debug", "medium": "info", "high": "error"}.get(normalized, normalized)


class HealthRecord(RecordModel):
    component: str = Field(min_length=1, max_length=200)
    status: Literal["healthy", "degraded", "down"] = "healthy"
    checked_at: datetime = Field(default_factory=utcnow)
    details: dict[str, Any] = Field(default_factory=dict)
