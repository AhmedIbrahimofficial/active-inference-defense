"""FastAPI routes for the AISS Engineering Agent.

Exposes endpoints for:
- Health reports
- Feature inventory (source files, functions, classes, routes)
- Dependency information
- Test discovery and execution
- Scan triggering
- Intelligence analysis (knowledge graph + reasoning)
- Diagnosis (log analysis + root cause)
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, HTTPException

from config import config
from diagnosis.log_analyzer import LogAnalyzer
from diagnosis.root_cause_analyzer import RootCauseAnalyzer
from discovery.dependency_analyzer import DependencyAnalyzer
from discovery.feature_discovery import FeatureDiscovery
from discovery.route_discovery import RouteDiscovery
from discovery.source_scanner import SourceScanner
from intelligence.context.inventory_bridge import inventory_to_context
from intelligence.core.intelligence_core import IntelligenceCore
from memory.engineering_memory import EngineeringMemory
from registry.feature_registry import FeatureRegistry
from registry.models import FeatureInventory
from reporting.health_reporter import HealthReporter
from testing.test_orchestrator import TestOrchestrator

router = APIRouter(prefix="/api/engineering", tags=["engineering"])

# ── Shared state ──────────────────────────────────────────────────────

_registry = FeatureRegistry()
_memory = EngineeringMemory()
_health_reporter = HealthReporter()

# Cache of the latest scan results
_latest_inventory: FeatureInventory | None = None
_latest_graph = None
_latest_report = None


def _ensure_scan() -> FeatureInventory:
    """Ensure a scan has been performed; run one if not."""
    global _latest_inventory, _latest_graph, _latest_report

    if _latest_inventory is not None:
        return _latest_inventory

    return _run_scan()


def _run_scan() -> FeatureInventory:
    """Run a full discovery scan and persist results."""
    global _latest_inventory, _latest_graph, _latest_report

    import time

    start = time.time()

    # 1. Source scanning
    scanner = SourceScanner()
    source_files = scanner.scan()
    manifests = scanner.scan_manifests()

    # 2. Feature discovery
    discovery = FeatureDiscovery()
    functions, classes, imports = discovery.discover_all(source_files)

    # 3. Route discovery
    route_discovery = RouteDiscovery()
    routes = route_discovery.discover_all(source_files)

    # 4. Test discovery (both AISS app tests and engineering agent tests)
    orchestrator = TestOrchestrator()
    aiss_tests, agent_tests = orchestrator.discover_all_tests(source_files)

    # 5. Dependency analysis
    dep_analyzer = DependencyAnalyzer()
    dependencies = dep_analyzer.parse_manifests(manifests)
    graph, dep_edges = dep_analyzer.build_import_graph(source_files, imports)

    # 6. Build inventory
    duration_ms = int((time.time() - start) * 1000)
    inventory = FeatureInventory(
        source_files=source_files,
        functions=functions,
        classes=classes,
        imports=imports,
        routes=routes,
        test_files=aiss_tests,
        agent_test_files=agent_tests,
        dependencies=dependencies,
        dependency_edges=dep_edges,
        scan_duration_ms=duration_ms,
    )

    # 7. Measure coverage
    from discovery.coverage_analyzer import CoverageAnalyzer
    coverage_analyzer = CoverageAnalyzer()
    coverage_data = coverage_analyzer.measure_python_coverage()

    # 8. Generate health report
    vitest_exists = (config.project_root / config.vitest_config).exists()
    pytest_exists = (config.agent_dir / "pyproject.toml").exists()
    report = _health_reporter.generate_report(
        inventory, graph, vitest_exists, pytest_exists, coverage_data
    )

    # 9. Persist
    _registry.save_scan(inventory)
    _memory.save_health_report(report)
    _memory.record_event("scan_complete", {
        "source_files": len(source_files),
        "functions": len(functions),
        "routes": len(routes),
        "aiss_app_tests": len(aiss_tests),
        "agent_tests": len(agent_tests),
        "coverage": coverage_data.python_line_coverage,
        "duration_ms": duration_ms,
    })

    _latest_inventory = inventory
    _latest_graph = graph
    _latest_report = report

    return inventory


# ── Endpoints ─────────────────────────────────────────────────────────


@router.get("/health")
async def get_health() -> dict[str, Any]:
    """Get the latest engineering health report."""
    _ensure_scan()
    if _latest_report is None:
        raise HTTPException(status_code=500, detail="No health report available")
    return _latest_report.model_dump()


@router.get("/health/text")
async def get_health_text() -> str:
    """Get a human-readable health report."""
    _ensure_scan()
    if _latest_report is None:
        raise HTTPException(status_code=500, detail="No health report available")
    return _health_reporter.format_report_text(_latest_report)


@router.post("/scan")
async def trigger_scan() -> dict[str, Any]:
    """Trigger a new discovery scan."""
    global _latest_inventory, _latest_graph, _latest_report
    _latest_inventory = None  # Force re-scan
    inventory = _run_scan()
    return {
        "scan_run_id": _registry.get_latest_scan_id(),
        "source_files": len(inventory.source_files),
        "functions": len(inventory.functions),
        "classes": len(inventory.classes),
        "routes": len(inventory.routes),
        "aiss_app_test_files": len(inventory.test_files),
        "agent_test_files": len(inventory.agent_test_files),
        "dependencies": len(inventory.dependencies),
        "scan_duration_ms": inventory.scan_duration_ms,
    }


@router.get("/features")
async def get_features() -> dict[str, Any]:
    """Get the feature inventory from the latest scan."""
    inventory = _ensure_scan()
    return {
        "source_files": len(inventory.source_files),
        "functions": len(inventory.functions),
        "classes": len(inventory.classes),
        "imports": len(inventory.imports),
        "routes": len(inventory.routes),
        "aiss_app_test_files": len(inventory.test_files),
        "agent_test_files": len(inventory.agent_test_files),
        "scanned_at": inventory.scanned_at.isoformat(),
        "scan_duration_ms": inventory.scan_duration_ms,
    }


@router.get("/features/source-files")
async def get_source_files() -> list[dict[str, Any]]:
    """Get all discovered source files."""
    inventory = _ensure_scan()
    return [sf.model_dump() for sf in inventory.source_files]


@router.get("/features/functions")
async def get_functions() -> list[dict[str, Any]]:
    """Get all discovered functions."""
    inventory = _ensure_scan()
    return [fn.model_dump() for fn in inventory.functions]


@router.get("/features/classes")
async def get_classes() -> list[dict[str, Any]]:
    """Get all discovered classes."""
    inventory = _ensure_scan()
    return [cls.model_dump() for cls in inventory.classes]


@router.get("/features/routes")
async def get_routes() -> list[dict[str, Any]]:
    """Get all discovered routes."""
    inventory = _ensure_scan()
    return [r.model_dump() for r in inventory.routes]


@router.get("/features/test-files")
async def get_test_files() -> list[dict[str, Any]]:
    """Get all discovered test files."""
    inventory = _ensure_scan()
    return [tf.model_dump() for tf in inventory.test_files]


@router.get("/dependencies")
async def get_dependencies() -> dict[str, Any]:
    """Get dependency information."""
    inventory = _ensure_scan()
    dep_analyzer = DependencyAnalyzer()
    stats = dep_analyzer.get_graph_stats(_latest_graph) if _latest_graph else {}
    return {
        "total": len(inventory.dependencies),
        "edges": len(inventory.dependency_edges),
        "graph_stats": stats,
        "dependencies": [dep.model_dump() for dep in inventory.dependencies],
    }


@router.get("/dependencies/graph")
async def get_dependency_graph() -> dict[str, Any]:
    """Get the dependency graph structure."""
    _ensure_scan()
    if _latest_graph is None:
        return {"nodes": [], "edges": []}

    nodes = []
    for node, data in _latest_graph.nodes(data=True):
        nodes.append({"id": node, **data})

    edges = []
    for u, v, data in _latest_graph.edges(data=True):
        edges.append({"source": u, "target": v, **data})

    return {"nodes": nodes, "edges": edges}


@router.get("/tests")
async def get_tests() -> dict[str, Any]:
    """Get test discovery results, separated by category."""
    inventory = _ensure_scan()
    return {
        "aiss_app_test_files": len(inventory.test_files),
        "agent_test_files": len(inventory.agent_test_files),
        "total_test_files": len(inventory.test_files) + len(inventory.agent_test_files),
        "aiss_app_tests": [tf.model_dump() for tf in inventory.test_files],
        "agent_tests": [tf.model_dump() for tf in inventory.agent_test_files],
    }


@router.post("/tests/run")
async def run_tests() -> dict[str, Any]:
    """Run all available test suites."""
    import json

    orchestrator = TestOrchestrator()
    summary = orchestrator.run_all()

    # Persist to memory
    summary_dict = {
        "total_suites": summary.total_suites,
        "total_tests": summary.total_tests,
        "total_passed": summary.total_passed,
        "total_failed": summary.total_failed,
        "total_errors": summary.total_errors,
        "total_skipped": summary.total_skipped,
        "total_duration_ms": summary.total_duration_ms,
        "overall_status": summary.overall_status.value,
        "results": [
            {
                "suite_name": r.suite_name,
                "framework": r.framework.value if r.framework else "unknown",
                "status": r.status.value,
                "total": r.total,
                "passed": r.passed,
                "failed": r.failed,
                "errors": r.errors,
                "skipped": r.skipped,
                "duration_ms": r.duration_ms,
                "error_message": r.error_message,
            }
            for r in summary.results
        ],
    }
    _memory.save_test_run(json.dumps(summary_dict), summary.overall_status.value)
    _memory.record_event("test_run", summary_dict)

    return summary_dict


@router.get("/memory/events")
async def get_memory_events(limit: int = 50) -> list[dict[str, Any]]:
    """Get recent engineering memory events."""
    return _memory.get_recent_events(limit)


@router.get("/monitor/events")
async def get_monitor_events(limit: int = 50) -> list[dict[str, Any]]:
    """Get recent monitor events including intelligence analysis results.

    These come from the monitor.py SQLite event log (monitor_events table).
    Each event with event_type='incremental_scan' may contain an 'intelligence'
    key in its details, which the dashboard Intelligence page uses.
    """
    import sqlite3
    import json
    from pathlib import Path

    db_path = Path(config.agent_dir) / "aiss_engineering.db"
    if not db_path.exists():
        return []

    try:
        conn = sqlite3.connect(str(db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT id, timestamp, event_type, changed_files,
                      affected_tests, test_results, duration_ms,
                      memory_kb, status, details
               FROM monitor_events
               ORDER BY id DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()
        conn.close()

        result = []
        for r in rows:
            entry: dict[str, Any] = dict(r)
            # Parse JSON columns
            for col in ("details", "changed_files", "affected_tests", "test_results"):
                raw = entry.get(col)
                if isinstance(raw, str):
                    try:
                        entry[col] = json.loads(raw)
                    except Exception:
                        entry[col] = {}
            result.append(entry)
        return result
    except Exception as exc:
        return [{"error": str(exc)}]


@router.post("/tests/api")
async def run_api_tests() -> dict[str, Any]:
    """Run API route tests (static validation + optional live tests)."""

    from testing.api_test_runner import APITestConfig, APITestRunner

    inventory = _ensure_scan()
    runner = APITestRunner()
    results = runner.run(inventory.routes, APITestConfig(skip_live_tests=True))

    results_dict = [
        {
            "suite_name": r.suite_name,
            "status": r.status.value,
            "total": r.total,
            "passed": r.passed,
            "failed": r.failed,
            "error_message": r.error_message,
        }
        for r in results
    ]
    _memory.record_event("api_test_run", {"results": results_dict})
    return {"results": results_dict}


@router.post("/tests/browser")
async def run_browser_tests() -> dict[str, Any]:
    """Run browser tests (TanStack route validation + optional Playwright)."""

    from testing.browser_test_runner import BrowserTestConfig, BrowserTestRunner

    inventory = _ensure_scan()
    runner = BrowserTestRunner()
    results = runner.run(inventory.routes, BrowserTestConfig(skip_if_no_browsers=True))

    results_dict = [
        {
            "suite_name": r.suite_name,
            "status": r.status.value,
            "total": r.total,
            "passed": r.passed,
            "failed": r.failed,
            "error_message": r.error_message,
        }
        for r in results
    ]
    _memory.record_event("browser_test_run", {"results": results_dict})
    return {"results": results_dict}


@router.get("/memory/health-history")
async def get_health_history(limit: int = 10) -> list[dict[str, Any]]:
    """Get health report history."""
    return _memory.get_health_history(limit)


@router.get("/registry/scans")
async def get_scan_history() -> list[int]:
    """Get all scan run IDs."""
    return _registry.get_all_scan_ids()


# ── Intelligence endpoints ─────────────────────────────────────────────────


@router.post("/intelligence/analyze")
async def intelligence_analyze(
    modified_files: list[str] = Body(default=[]),
) -> dict[str, Any]:
    """Run the full intelligence pipeline on the latest scan.

    Optionally accepts a JSON body with a ``modified_files`` list to scope
    the analysis to recently changed files.

    Returns hypotheses, confidence score, reasoning trace, and warnings.
    """
    inventory = _ensure_scan()
    ctx = inventory_to_context(inventory, health_report=_latest_report, modified_files=modified_files or [])

    core = IntelligenceCore()
    try:
        core.initialize()
        result = core.analyze(ctx.model_dump())
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Intelligence analysis failed: {exc}") from exc
    finally:
        core.shutdown()

    return result


@router.get("/intelligence/status")
async def intelligence_status() -> dict[str, Any]:
    """Return the IntelligenceCore configuration and readiness status."""
    core = IntelligenceCore()
    try:
        core.initialize()
        status = core.get_status()
    finally:
        core.shutdown()
    return status


# ── Diagnosis endpoints ────────────────────────────────────────────────────


@router.post("/diagnosis/analyze-log")
async def diagnosis_analyze_log(
    log_text: str = Body(..., embed=True),
    test_file: str = Body(default=""),
) -> dict[str, Any]:
    """Analyze raw log/test output text and extract error patterns.

    Body (JSON):
        log_text:  Raw stdout/stderr from a test run or log file.
        test_file: Optional path to the failing test file.

    Returns entries, patterns, affected files, and counts.
    """
    analyzer = LogAnalyzer()
    result = analyzer.analyze_text(log_text, source=test_file or "<api>")
    return {
        "log_source": result.log_source,
        "entries_analyzed": result.entries_analyzed,
        "error_count": result.error_count,
        "traceback_count": result.traceback_count,
        "test_failure_count": result.test_failure_count,
        "patterns_detected": result.patterns_detected,
        "affected_files": result.affected_files,
        "relevant_entries": result.relevant_entries[:50],  # cap for HTTP response
    }


@router.post("/diagnosis/root-cause")
async def diagnosis_root_cause(
    test_output: str = Body(..., embed=True),
    test_file: str = Body(default=""),
    use_intelligence: bool = Body(default=True),
) -> dict[str, Any]:
    """Diagnose a test failure and return root cause + suggestions.

    Body (JSON):
        test_output:      Raw test runner output.
        test_file:        Path to the failing test file (optional).
        use_intelligence: Whether to run the intelligence reasoning layer
                          (default: true, requires a completed scan).

    Returns root_cause, confidence, confidence_band, suggestions, and patterns.
    """
    inventory = _ensure_scan() if use_intelligence else None
    analyzer = RootCauseAnalyzer(use_intelligence=use_intelligence)
    result = analyzer.analyze(
        test_output=test_output,
        test_file=test_file or None,
        inventory=inventory,
    )
    return {
        "failure_id": result.failure_id,
        "root_cause": result.root_cause,
        "confidence": result.confidence,
        "confidence_band": result.confidence_band,
        "related_files": result.related_files,
        "suggestions": result.suggestions,
        "patterns": result.patterns,
        "top_hypothesis": result.top_hypothesis,
        "metadata": result.metadata,
    }


# ── Parts 2–7 Pipeline endpoint ───────────────────────────────────────────


@router.post("/intelligence/pipeline")
async def intelligence_pipeline(
    source_files: list[str] = Body(default=[]),
    log_text: str = Body(default=""),
    changed_files: list[str] = Body(default=[]),
    test_results: dict[str, Any] = Body(default={}),
) -> dict[str, Any]:
    """Run the full Parts 2–7 intelligence pipeline.

    Stages (all optional — skipped when inputs are absent):
      P2 Code Intelligence  — parse source, build call graph, CFG, DFG, semantics
      P3 Evidence           — normalize logs/tests/changes into EvidenceRecords
      P4 Impact             — dependency graph, change impact, risk
      P5 Root Cause         — fault localization, hypothesis ranking
      P6 Memory             — index findings, retrieve historical patterns
      P7 Decision           — recommend next diagnostic action

    Body (JSON):
        source_files:   Absolute paths to source files to analyse (Part 2).
        log_text:       Raw log / test runner output (Part 3 evidence extraction).
        changed_files:  Modified file paths for impact and evidence (Parts 3+4).
        test_results:   Test runner results dict with 'test_files' list (Part 3).

    Returns a structured dict with per-part results and a decision recommendation.
    """
    try:
        from intelligence.pipeline import IntelligencePipeline
        # Use the latest scan inventory as engineering context if available
        inventory = _latest_inventory

        ctx = None
        if inventory:
            try:
                ctx = inventory_to_context(inventory)
            except Exception:
                pass

        pipeline = IntelligencePipeline()
        result = pipeline.run(
            source_files=source_files,
            log_text=log_text,
            changed_files=changed_files,
            test_results=test_results,
            engineering_context=ctx,
        )
        return result
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/intelligence/pipeline/status")
async def intelligence_pipeline_status() -> dict[str, Any]:
    """Return availability status for each pipeline stage (Parts 2–7)."""
    stages: dict[str, Any] = {}
    checks = [
        ("part2_code", "intelligence.code.code_intelligence_engine", "CodeIntelligenceEngine"),
        ("part3_evidence", "intelligence.evidence.evidence_collector", "EvidenceCollector"),
        ("part4_impact", "intelligence.impact.dependency_graph", "UnifiedDependencyGraph"),
        ("part5_rootcause", "intelligence.rootcause.rootcause_engine", "RootCauseReasoningEngine"),
        ("part6_memory", "intelligence.engmemory.engineering_memory_repository", "EngineeringMemoryRepository"),
        ("part7_decision", "intelligence.decision.decision_engine", "DiagnosticDecisionEngine"),
    ]
    for stage_name, module, klass in checks:
        try:
            import importlib
            mod = importlib.import_module(module)
            getattr(mod, klass)
            stages[stage_name] = "available"
        except Exception as exc:
            stages[stage_name] = f"unavailable: {exc}"

    return {"pipeline_stages": stages, "all_available": all(
        v == "available" for v in stages.values()
    )}
