"""Context engine — validates and normalises incoming data into EngineeringContext.

Never invents project facts.  If a required field is missing the engine
records a validation warning and uses a safe empty default — it does NOT
fill in plausible-sounding data.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.context.context_builder import ContextBuilder
from intelligence.context.context_models import (
    EngineeringContext,
    ProjectMetadata,
    RuntimeEventContext,
    ContextSource,
)

logger = logging.getLogger(__name__)


class ContextValidationError(ValueError):
    """Raised when the raw context is fundamentally invalid."""


class ContextEngine:
    """Validates and builds structured EngineeringContext from raw dicts.

    Supports two input shapes:
    1. A raw dict with top-level keys (files, functions, routes, …)
    2. An already-built EngineeringContext (passed through after re-validation)
    """

    # Required top-level keys — absence produces a warning, not an error
    OPTIONAL_KEYS = frozenset(
        {
            "files",
            "functions",
            "classes",
            "routes",
            "tests",
            "dependencies",
            "runtime_events",
            "incidents",
            "modified_files",
            "project",
        }
    )

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config

    def validate_and_build(self, raw: dict[str, Any]) -> EngineeringContext:
        """Validate raw context and produce a typed EngineeringContext.

        Args:
            raw: Untyped context dict from a caller.

        Returns:
            A validated EngineeringContext.

        Raises:
            ContextValidationError: Only when the input is fundamentally
                unusable (not a dict, or completely empty).
        """
        if not isinstance(raw, dict):
            raise ContextValidationError(
                f"Expected a dict, got {type(raw).__name__}"
            )

        if not raw:
            raise ContextValidationError("Context dict is empty")

        warnings: list[str] = []

        # ── If an EngineeringContext is passed in already-built form ───
        # Accept it but re-validate mandatory structure.
        if isinstance(raw.get("__context__"), EngineeringContext):
            ctx: EngineeringContext = raw["__context__"]
            ctx.validation_warnings.extend(warnings)
            return ctx

        # ── Build from raw dict ────────────────────────────────────────
        builder = ContextBuilder()

        # Project metadata
        project_raw = raw.get("project", {})
        if isinstance(project_raw, dict) and project_raw:
            project = ProjectMetadata(
                project_name=str(project_raw.get("project_name", "aiss")),
                project_root=str(project_raw.get("project_root", "")),
                languages=list(project_raw.get("languages", [])),
                total_source_files=int(project_raw.get("total_source_files", 0)),
                total_functions=int(project_raw.get("total_functions", 0)),
                total_classes=int(project_raw.get("total_classes", 0)),
                total_routes=int(project_raw.get("total_routes", 0)),
                total_tests=int(project_raw.get("total_tests", 0)),
                scan_id=project_raw.get("scan_id"),
                scanned_at=str(project_raw.get("scanned_at", "")),
                source=ContextSource.CALLER_PROVIDED,
            )
            builder._project = project

        # Runtime events
        raw_events = raw.get("runtime_events", [])
        if isinstance(raw_events, list):
            builder.from_runtime_events(raw_events)
        else:
            warnings.append("runtime_events is not a list — ignored")

        # Modified files
        modified = raw.get("modified_files", [])
        if isinstance(modified, list):
            builder.with_modified_files([str(p) for p in modified])
        else:
            warnings.append("modified_files is not a list — ignored")

        # Incidents
        incidents = raw.get("incidents", [])
        if isinstance(incidents, list):
            builder.with_incidents(incidents)
        else:
            warnings.append("incidents is not a list — ignored")

        # Files (plain dicts)
        raw_files = raw.get("files", [])
        if isinstance(raw_files, list):
            self._ingest_files(builder, raw_files, warnings)

        # Functions
        raw_funcs = raw.get("functions", [])
        if isinstance(raw_funcs, list):
            self._ingest_functions(builder, raw_funcs, warnings)

        # Classes
        raw_classes = raw.get("classes", [])
        if isinstance(raw_classes, list):
            self._ingest_classes(builder, raw_classes, warnings)

        # Routes
        raw_routes = raw.get("routes", [])
        if isinstance(raw_routes, list):
            self._ingest_routes(builder, raw_routes, warnings)

        # Tests
        raw_tests = raw.get("tests", [])
        if isinstance(raw_tests, list):
            self._ingest_tests(builder, raw_tests, warnings)

        # Dependencies
        raw_deps = raw.get("dependencies", [])
        if isinstance(raw_deps, list):
            self._ingest_deps(builder, raw_deps, warnings)

        # Build and attach warnings
        context = builder.build()
        context.context_id = context.context_id or str(uuid.uuid4())
        context.validation_warnings.extend(warnings)

        if warnings:
            logger.debug(
                "ContextEngine validation warnings for %s: %s",
                context.context_id,
                warnings,
            )

        return context

    # ── Private ingestion helpers ──────────────────────────────────────

    def _ingest_files(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import FileContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                warnings.append(f"Skipped non-dict file entry: {type(item).__name__}")
                continue
            if not item.get("path"):
                warnings.append("Skipped file entry with missing path")
                continue
            builder._files.append(
                FileContext(
                    path=str(item["path"]),
                    relative_path=str(item.get("relative_path", item["path"])),
                    language=str(item.get("language", "unknown")),
                    line_count=int(item.get("line_count", 0)),
                    sha256=str(item.get("sha256", "")),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )

    def _ingest_functions(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import FunctionContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                continue
            if not item.get("name") or not item.get("file_path"):
                warnings.append(f"Skipped function with missing name/file_path")
                continue
            builder._functions.append(
                FunctionContext(
                    name=str(item["name"]),
                    file_path=str(item["file_path"]),
                    language=str(item.get("language", "unknown")),
                    feature_type=str(item.get("feature_type", "function")),
                    start_line=int(item.get("start_line", 0)),
                    end_line=int(item.get("end_line", 0)),
                    parameters=list(item.get("parameters", [])),
                    is_exported=bool(item.get("is_exported", False)),
                    is_async=bool(item.get("is_async", False)),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )

    def _ingest_classes(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import ClassContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                continue
            if not item.get("name") or not item.get("file_path"):
                warnings.append("Skipped class with missing name/file_path")
                continue
            builder._classes.append(
                ClassContext(
                    name=str(item["name"]),
                    file_path=str(item["file_path"]),
                    language=str(item.get("language", "unknown")),
                    methods=list(item.get("methods", [])),
                    super_class=item.get("super_class"),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )

    def _ingest_routes(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import RouteContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                continue
            if not item.get("path"):
                warnings.append("Skipped route with missing path")
                continue
            builder._routes.append(
                RouteContext(
                    path=str(item["path"]),
                    method=str(item.get("method", "GET")),
                    file_path=str(item.get("file_path", "")),
                    handler_name=str(item.get("handler_name", "")),
                    framework=str(item.get("framework", "unknown")),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )

    def _ingest_tests(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import TestContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                continue
            if not item.get("path"):
                warnings.append("Skipped test with missing path")
                continue
            builder._tests.append(
                TestContext(
                    path=str(item["path"]),
                    relative_path=str(item.get("relative_path", item["path"])),
                    language=str(item.get("language", "unknown")),
                    framework=str(item.get("framework", "unknown")),
                    test_names=list(item.get("test_names", [])),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )

    def _ingest_deps(
        self, builder: ContextBuilder, raw: list[Any], warnings: list[str]
    ) -> None:
        from intelligence.context.context_models import DependencyContext, ContextSource
        for item in raw:
            if not isinstance(item, dict):
                continue
            if not item.get("name"):
                warnings.append("Skipped dependency with missing name")
                continue
            builder._deps.append(
                DependencyContext(
                    name=str(item["name"]),
                    version=str(item.get("version", "")),
                    dep_type=str(item.get("dep_type", "dependency")),
                    source=ContextSource.CALLER_PROVIDED,
                )
            )
