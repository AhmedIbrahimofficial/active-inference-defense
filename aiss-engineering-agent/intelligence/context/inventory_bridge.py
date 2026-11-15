"""Bridge: converts a FeatureInventory + HealthReport into an EngineeringContext.

Used by main.py and api/routes.py so the intelligence layer can analyze
any scan result without coupling to the discovery layer's internal models.
"""

from __future__ import annotations

import uuid
from typing import Any

from intelligence.context.context_models import (
    ClassContext,
    ContextSource,
    DependencyContext,
    EngineeringContext,
    FileContext,
    FunctionContext,
    ProjectMetadata,
    RouteContext,
    RuntimeEventContext,
    TestContext,
)


def inventory_to_context(
    inventory: Any,
    health_report: Any | None = None,
    test_results: dict[str, Any] | None = None,
    modified_files: list[str] | None = None,
) -> EngineeringContext:
    """Convert a FeatureInventory (+ optional extras) into an EngineeringContext.

    Args:
        inventory:      FeatureInventory from a discovery scan.
        health_report:  Optional HealthReport to surface issues as runtime events.
        test_results:   Optional dict with keys 'failed', 'passed', 'skipped'
                        and a 'test_files' list — from TestOrchestrator or monitor.
        modified_files: Optional list of recently changed file paths.

    Returns:
        A fully populated EngineeringContext ready for IntelligenceCore.analyze().
    """
    src = ContextSource.PHASE_A_SCAN

    files = [
        FileContext(
            path=f.path,
            relative_path=f.relative_path,
            language=f.language.value if hasattr(f.language, "value") else str(f.language),
            line_count=f.line_count,
            sha256=getattr(f, "sha256", ""),
            source=src,
        )
        for f in inventory.source_files
    ]

    functions = [
        FunctionContext(
            name=fn.name,
            file_path=fn.file_path,
            language=fn.language.value if hasattr(fn.language, "value") else str(fn.language),
            feature_type=fn.feature_type.value if hasattr(fn.feature_type, "value") else str(fn.feature_type),
            start_line=fn.start_line,
            end_line=fn.end_line,
            parameters=list(fn.parameters),
            is_exported=fn.is_exported,
            is_async=fn.is_async,
            source=src,
        )
        for fn in inventory.functions
    ]

    classes = [
        ClassContext(
            name=cls.name,
            file_path=cls.file_path,
            language=cls.language.value if hasattr(cls.language, "value") else str(cls.language),
            start_line=cls.start_line,
            end_line=cls.end_line,
            methods=list(cls.methods),
            super_class=cls.super_class,
            source=src,
        )
        for cls in inventory.classes
    ]

    routes = [
        RouteContext(
            path=r.path,
            method=r.method,
            file_path=r.file_path,
            handler_name=r.handler_name,
            framework=r.framework.value if hasattr(r.framework, "value") else str(r.framework),
            source=src,
        )
        for r in inventory.routes
    ]

    all_tests = list(inventory.test_files) + list(inventory.agent_test_files)
    tests = [
        TestContext(
            path=t.path,
            relative_path=t.relative_path,
            language=t.language.value if hasattr(t.language, "value") else str(t.language),
            framework=t.framework.value if hasattr(t.framework, "value") else str(t.framework),
            test_names=list(t.test_names),
            source=src,
        )
        for t in all_tests
    ]

    deps = [
        DependencyContext(
            name=d.name,
            version=d.version,
            dep_type=d.dep_type.value if hasattr(d.dep_type, "value") else str(d.dep_type),
            source=src,
        )
        for d in inventory.dependencies
    ]

    # Surface health issues as runtime events
    runtime_events: list[RuntimeEventContext] = []
    if health_report is not None:
        for issue in getattr(health_report, "issues", []):
            runtime_events.append(
                RuntimeEventContext(
                    event_type="health_issue",
                    message=issue,
                    severity="warning",
                    source=ContextSource.PHASE_A_SCAN,
                )
            )

    # Surface test failures as runtime events
    if test_results:
        for tf in test_results.get("test_files", []):
            if isinstance(tf, dict) and tf.get("status") == "failed":
                runtime_events.append(
                    RuntimeEventContext(
                        event_type="test_failure",
                        message=f"Test failed: {tf.get('file', 'unknown')}",
                        file_path=tf.get("file", ""),
                        severity="error",
                        source=ContextSource.CALLER_PROVIDED,
                        raw=tf,
                    )
                )

    # Determine language distribution
    lang_counts: dict[str, int] = {}
    for f in inventory.source_files:
        lang = f.language.value if hasattr(f.language, "value") else str(f.language)
        lang_counts[lang] = lang_counts.get(lang, 0) + 1

    project = ProjectMetadata(
        project_name="aiss",
        total_source_files=len(files),
        total_functions=len(functions),
        total_classes=len(classes),
        total_routes=len(routes),
        total_tests=len(tests),
        languages=list(lang_counts.keys()),
        source=src,
    )

    return EngineeringContext(
        context_id=str(uuid.uuid4()),
        project=project,
        files=files,
        functions=functions,
        classes=classes,
        routes=routes,
        tests=tests,
        dependencies=deps,
        runtime_events=runtime_events,
        modified_files=modified_files or [],
    )
