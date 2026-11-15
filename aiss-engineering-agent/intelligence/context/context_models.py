"""Structured engineering context models for the intelligence layer.

Context is always traceable to its original source (Phase A discovery or
caller-provided data).  Fields are never invented when missing — they are
explicitly None or empty.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ContextSource(str, Enum):
    """Origin of a context field's value."""

    PHASE_A_SCAN = "phase_a_scan"
    CALLER_PROVIDED = "caller_provided"
    INFERRED = "inferred"
    MISSING = "missing"


class FileContext(BaseModel):
    """Context for a single source file."""

    path: str
    relative_path: str
    language: str
    line_count: int = 0
    sha256: str = ""
    source: ContextSource = ContextSource.PHASE_A_SCAN


class FunctionContext(BaseModel):
    """Context for a discovered function or method."""

    name: str
    file_path: str
    language: str
    feature_type: str
    start_line: int = 0
    end_line: int = 0
    parameters: list[str] = Field(default_factory=list)
    is_exported: bool = False
    is_async: bool = False
    source: ContextSource = ContextSource.PHASE_A_SCAN


class ClassContext(BaseModel):
    """Context for a discovered class."""

    name: str
    file_path: str
    language: str
    start_line: int = 0
    end_line: int = 0
    methods: list[str] = Field(default_factory=list)
    super_class: str | None = None
    source: ContextSource = ContextSource.PHASE_A_SCAN


class RouteContext(BaseModel):
    """Context for a discovered API or page route."""

    path: str
    method: str = "GET"
    file_path: str = ""
    handler_name: str = ""
    framework: str = "unknown"
    source: ContextSource = ContextSource.PHASE_A_SCAN


class TestContext(BaseModel):
    """Context for a test file."""

    path: str
    relative_path: str
    language: str
    framework: str = "unknown"
    test_names: list[str] = Field(default_factory=list)
    source: ContextSource = ContextSource.PHASE_A_SCAN


class DependencyContext(BaseModel):
    """Context for a declared or inferred dependency."""

    name: str
    version: str = ""
    dep_type: str = "dependency"
    source: ContextSource = ContextSource.PHASE_A_SCAN


class RuntimeEventContext(BaseModel):
    """A runtime event (e.g. test failure, deployment error)."""

    event_type: str
    message: str
    file_path: str = ""
    line: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    severity: str = "info"  # info | warning | error | critical
    source: ContextSource = ContextSource.CALLER_PROVIDED
    raw: dict[str, Any] = Field(default_factory=dict)


class IncidentContext(BaseModel):
    """A historical incident or failure event."""

    incident_id: str
    description: str
    affected_files: list[str] = Field(default_factory=list)
    resolution: str = ""
    occurred_at: str = ""
    source: ContextSource = ContextSource.PHASE_A_SCAN


class ProjectMetadata(BaseModel):
    """High-level project metadata."""

    project_name: str = "aiss"
    project_root: str = ""
    languages: list[str] = Field(default_factory=list)
    total_source_files: int = 0
    total_functions: int = 0
    total_classes: int = 0
    total_routes: int = 0
    total_tests: int = 0
    scan_id: int | None = None
    scanned_at: str = ""
    source: ContextSource = ContextSource.PHASE_A_SCAN


class EngineeringContext(BaseModel):
    """Complete structured engineering context for one intelligence operation.

    All fields are traceable to their ContextSource.
    Fields that are unavailable remain empty / None — never invented.
    """

    # ── Identity ──────────────────────────────────────────────────────
    context_id: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())

    # ── Project ───────────────────────────────────────────────────────
    project: ProjectMetadata = Field(default_factory=ProjectMetadata)

    # ── Entities ──────────────────────────────────────────────────────
    files: list[FileContext] = Field(default_factory=list)
    functions: list[FunctionContext] = Field(default_factory=list)
    classes: list[ClassContext] = Field(default_factory=list)
    routes: list[RouteContext] = Field(default_factory=list)
    tests: list[TestContext] = Field(default_factory=list)
    dependencies: list[DependencyContext] = Field(default_factory=list)

    # ── Events and incidents ──────────────────────────────────────────
    runtime_events: list[RuntimeEventContext] = Field(default_factory=list)
    incidents: list[IncidentContext] = Field(default_factory=list)

    # ── File modifications (from ContinuousMonitor) ───────────────────
    modified_files: list[str] = Field(default_factory=list)

    # ── Validation metadata ───────────────────────────────────────────
    validation_warnings: list[str] = Field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        """Compact summary for storage / logging."""
        return {
            "context_id": self.context_id,
            "created_at": self.created_at,
            "project_name": self.project.project_name,
            "files": len(self.files),
            "functions": len(self.functions),
            "classes": len(self.classes),
            "routes": len(self.routes),
            "tests": len(self.tests),
            "dependencies": len(self.dependencies),
            "runtime_events": len(self.runtime_events),
            "incidents": len(self.incidents),
            "modified_files": len(self.modified_files),
            "validation_warnings": self.validation_warnings,
        }
