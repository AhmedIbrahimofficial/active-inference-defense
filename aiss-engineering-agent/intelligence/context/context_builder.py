"""Context builder — converts Phase A data structures to EngineeringContext.

Reuses Phase A FeatureInventory and FeatureRegistry without duplicating
discovery logic.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from intelligence.context.context_models import (
    ClassContext,
    ContextSource,
    DependencyContext,
    EngineeringContext,
    FileContext,
    FunctionContext,
    IncidentContext,
    ProjectMetadata,
    RouteContext,
    RuntimeEventContext,
    TestContext,
)


class ContextBuilder:
    """Builds an EngineeringContext from various data sources.

    All builder methods are additive — call them in any order and they
    accumulate into the context.

    Example:
        builder = ContextBuilder()
        builder.from_feature_inventory(inventory)
        builder.from_runtime_events(events)
        context = builder.build()
    """

    def __init__(self) -> None:
        self._project = ProjectMetadata()
        self._files: list[FileContext] = []
        self._functions: list[FunctionContext] = []
        self._classes: list[ClassContext] = []
        self._routes: list[RouteContext] = []
        self._tests: list[TestContext] = []
        self._deps: list[DependencyContext] = []
        self._events: list[RuntimeEventContext] = []
        self._incidents: list[IncidentContext] = []
        self._modified_files: list[str] = []
        self._warnings: list[str] = []

    # ── Phase A integration ────────────────────────────────────────────

    def from_feature_inventory(self, inventory: Any) -> "ContextBuilder":
        """Populate from a Phase A FeatureInventory object.

        No import of registry.models here — we use duck-typing so tests can
        pass plain objects.
        """
        # Files
        for sf in getattr(inventory, "source_files", []):
            self._files.append(
                FileContext(
                    path=str(sf.path),
                    relative_path=str(sf.relative_path),
                    language=getattr(sf.language, "value", str(sf.language)),
                    line_count=getattr(sf, "line_count", 0),
                    sha256=getattr(sf, "sha256", ""),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Functions
        for fn in getattr(inventory, "functions", []):
            self._functions.append(
                FunctionContext(
                    name=str(fn.name),
                    file_path=str(fn.file_path),
                    language=getattr(fn.language, "value", str(fn.language)),
                    feature_type=getattr(fn.feature_type, "value", str(getattr(fn, "feature_type", "function"))),
                    start_line=getattr(fn, "start_line", 0),
                    end_line=getattr(fn, "end_line", 0),
                    parameters=list(getattr(fn, "parameters", [])),
                    is_exported=bool(getattr(fn, "is_exported", False)),
                    is_async=bool(getattr(fn, "is_async", False)),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Classes
        for cls in getattr(inventory, "classes", []):
            self._classes.append(
                ClassContext(
                    name=str(cls.name),
                    file_path=str(cls.file_path),
                    language=getattr(cls.language, "value", str(cls.language)),
                    start_line=getattr(cls, "start_line", 0),
                    end_line=getattr(cls, "end_line", 0),
                    methods=list(getattr(cls, "methods", [])),
                    super_class=getattr(cls, "super_class", None),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Routes
        for r in getattr(inventory, "routes", []):
            self._routes.append(
                RouteContext(
                    path=str(r.path),
                    method=str(getattr(r, "method", "GET")),
                    file_path=str(getattr(r, "file_path", "")),
                    handler_name=str(getattr(r, "handler_name", "")),
                    framework=getattr(getattr(r, "framework", "unknown"), "value", "unknown"),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Tests — both aiss_app and agent test files
        for tf in list(getattr(inventory, "test_files", [])) + list(
            getattr(inventory, "agent_test_files", [])
        ):
            self._tests.append(
                TestContext(
                    path=str(tf.path),
                    relative_path=str(tf.relative_path),
                    language=getattr(tf.language, "value", str(tf.language)),
                    framework=getattr(getattr(tf, "framework", "unknown"), "value", "unknown"),
                    test_names=list(getattr(tf, "test_names", [])),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Dependencies
        for dep in getattr(inventory, "dependencies", []):
            self._deps.append(
                DependencyContext(
                    name=str(dep.name),
                    version=str(getattr(dep, "version", "")),
                    dep_type=getattr(getattr(dep, "dep_type", "dependency"), "value", "dependency"),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

        # Project metadata
        scanned_at = ""
        if hasattr(inventory, "scanned_at"):
            scanned_at = str(inventory.scanned_at.isoformat()
                             if hasattr(inventory.scanned_at, "isoformat")
                             else inventory.scanned_at)

        # Collect unique languages
        langs = sorted({
            getattr(f.language, "value", str(f.language))
            for f in getattr(inventory, "source_files", [])
        })

        self._project = ProjectMetadata(
            project_name="aiss",
            languages=langs,
            total_source_files=len(getattr(inventory, "source_files", [])),
            total_functions=len(getattr(inventory, "functions", [])),
            total_classes=len(getattr(inventory, "classes", [])),
            total_routes=len(getattr(inventory, "routes", [])),
            total_tests=(
                len(getattr(inventory, "test_files", []))
                + len(getattr(inventory, "agent_test_files", []))
            ),
            scanned_at=scanned_at,
            source=ContextSource.PHASE_A_SCAN,
        )

        return self

    def from_registry(self, registry: Any) -> "ContextBuilder":
        """Supplement context from Phase A FeatureRegistry (cached scan data).

        Only adds data not already present from from_feature_inventory().
        """
        scan_id = registry.get_latest_scan_id()
        if scan_id is not None:
            self._project.scan_id = scan_id
        return self

    def with_project_root(self, project_root: str | Path) -> "ContextBuilder":
        """Set the project root path."""
        self._project.project_root = str(project_root)
        return self

    # ── Runtime data ───────────────────────────────────────────────────

    def from_runtime_events(self, events: list[dict[str, Any]]) -> "ContextBuilder":
        """Add runtime events (e.g. from EngineeringMemory.get_recent_events())."""
        for ev in events:
            self._events.append(
                RuntimeEventContext(
                    event_type=str(ev.get("event_type", "unknown")),
                    message=str(ev.get("message", "")),
                    file_path=str(ev.get("file_path", "")),
                    line=int(ev.get("line", 0)),
                    timestamp=str(ev.get("timestamp", "")),
                    severity=str(ev.get("severity", "info")),
                    raw=dict(ev),
                    source=ContextSource.PHASE_A_SCAN,
                )
            )
        return self

    def with_modified_files(self, paths: list[str]) -> "ContextBuilder":
        """Add a list of recently modified file paths (from ContinuousMonitor)."""
        self._modified_files.extend(paths)
        return self

    def with_incidents(self, incidents: list[dict[str, Any]]) -> "ContextBuilder":
        """Add historical incidents."""
        for inc in incidents:
            self._incidents.append(
                IncidentContext(
                    incident_id=str(inc.get("incident_id", str(uuid.uuid4()))),
                    description=str(inc.get("description", "")),
                    affected_files=list(inc.get("affected_files", [])),
                    resolution=str(inc.get("resolution", "")),
                    occurred_at=str(inc.get("occurred_at", "")),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )
        return self

    # ── Build ──────────────────────────────────────────────────────────

    def build(self) -> EngineeringContext:
        """Build and return the final EngineeringContext."""
        return EngineeringContext(
            context_id=str(uuid.uuid4()),
            project=self._project,
            files=self._files,
            functions=self._functions,
            classes=self._classes,
            routes=self._routes,
            tests=self._tests,
            dependencies=self._deps,
            runtime_events=self._events,
            incidents=self._incidents,
            modified_files=self._modified_files,
            validation_warnings=self._warnings,
        )
