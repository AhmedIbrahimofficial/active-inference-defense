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

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool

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
from udl.auth import require_api_key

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

    db_path = config.db_path
    if not db_path.exists():
        return []

    conn = None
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
        raise HTTPException(status_code=500, detail=f"Monitor events unavailable: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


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


@router.get("/runtime/snapshot")
async def runtime_snapshot() -> dict[str, Any]:
    """Module 2: Get the current runtime snapshot (processes, services, anomalies).

    Returns an honest ObservationFreshness tag so the Module 10 dashboard
    can distinguish LIVE data from STALE or NOT_INSTRUMENTED data.
    """
    try:
        from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
        engine = RuntimeIntelligenceEngine()
        engine.initialize()
        snapshot = engine.get_runtime_snapshot()
        engine.shutdown()
        return snapshot.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Runtime snapshot failed: {exc}") from exc


@router.get("/runtime/events")
async def runtime_events(
    limit: int = 100,
    severity: str | None = None,
    category: str | None = None,
) -> list[dict[str, Any]]:
    """Module 2: Get recent normalized runtime events."""
    try:
        from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
        engine = RuntimeIntelligenceEngine()
        engine.initialize()
        events = engine.get_recent_events(limit=limit, severity=severity, category=category)
        engine.shutdown()
        return events
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Runtime events failed: {exc}") from exc


@router.post("/runtime/analyze-log")
async def runtime_analyze_log(
    raw_text: str = Body(..., embed=True),
    source: str = Body(default=""),
    component_id: str = Body(default=""),
) -> dict[str, Any]:
    """Module 2: Normalize raw log text into structured runtime events.

    Returns NormalizedEvents with provenance, error signatures, severity,
    code entity mapping confidence, and correlation group IDs.
    """
    try:
        from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
        engine = RuntimeIntelligenceEngine()
        engine.initialize()
        events = engine.analyze_log_text(raw_text, source=source, component_id=component_id)
        engine.shutdown()
        return {
            "event_count": len(events),
            "events": [ev.to_evidence_dict() for ev in events[:100]],
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Runtime log analysis failed: {exc}") from exc


@router.post("/runtime/observe")
async def runtime_observe() -> dict[str, Any]:
    """Module 2: Trigger a full runtime observation cycle.

    Observes processes, services, ingests monitor events, runs correlation
    and anomaly detection.  Returns a summary of new events and anomalies.
    """
    try:
        from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
        engine = RuntimeIntelligenceEngine()
        engine.initialize()
        obs = engine.observe_and_analyze()
        engine.shutdown()
        return {
            "observation_id": obs.observation_id,
            "observed_at": obs.observed_at.isoformat(),
            "process_count": len(obs.processes),
            "service_count": len(obs.services),
            "new_event_count": len(obs.new_events),
            "anomaly_count": len(obs.anomalies),
            "errors": obs.errors,
            "duration_ms": obs.duration_ms,
            "services": [
                {
                    "service_id": s.service_id,
                    "name": s.name,
                    "is_alive": s.is_alive,
                    "freshness": s.freshness.value,
                    "response_time_ms": s.response_time_ms,
                    "error": s.error,
                }
                for s in obs.services
            ],
            "anomalies": [
                {
                    "anomaly_id": a.anomaly_id,
                    "type": a.anomaly_type.value,
                    "description": a.description,
                    "confidence": a.confidence,
                    "affected_component": a.affected_component,
                }
                for a in obs.anomalies
            ],
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Runtime observe failed: {exc}") from exc


@router.get("/digital-twin/snapshot")
async def digital_twin_snapshot() -> dict[str, Any]:
    """Module 10: Get the full Digital Twin system snapshot.

    Returns the complete system hierarchy, runtime state, module health,
    active incidents, and repair activities.  Every record is traceable
    to its actual source — no fabricated data.
    """
    try:
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder()
        snapshot = builder.build_snapshot()
        return snapshot.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Digital twin snapshot failed: {exc}") from exc


@router.get("/digital-twin/hierarchy")
async def digital_twin_hierarchy() -> dict[str, Any]:
    """Module 10: Get the system hierarchy (nodes + edges only)."""
    try:
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder()
        nodes, edges = builder._build_hierarchy()
        reg_inv = builder._get_registry_inventory()
        return {
            "nodes": [n.model_dump() for n in nodes],
            "edges": [e.model_dump() for e in edges],
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "total_routes": len(reg_inv.get("routes", [])),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/digital-twin/module-health")
async def digital_twin_module_health() -> list[dict[str, Any]]:
    """Module 10: Get health status of all AISS modules."""
    try:
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder()
        statuses = builder._build_module_health()
        return [s.model_dump() for s in statuses]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/digital-twin/timeline")
async def digital_twin_timeline(limit: int = 50) -> list[dict[str, Any]]:
    """Module 10: Historical event timeline (file changes, runtime events, incidents)."""
    try:
        from digital_twin import DigitalTwinBuilder
        builder = DigitalTwinBuilder()
        changes = builder._build_file_changes()
        events = builder._build_recent_events()
        timeline: list[dict[str, Any]] = []

        for ev in events[:limit]:
            timeline.append({
                "type": "runtime_event",
                "timestamp": ev.timestamp.isoformat(),
                "category": ev.category,
                "severity": ev.severity,
                "message": ev.message,
                "source": ev.source,
            })
        for ch in changes[:limit]:
            timeline.append({
                "type": "file_change",
                "timestamp": ch.timestamp.isoformat(),
                "file_path": ch.relative_path,
                "change_type": ch.change_type,
                "verification_status": ch.verification_status,
            })

        timeline.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return timeline[:limit]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/repair/plan")
async def create_repair_plan(
    incident_id: str = Body(default=""),
    root_cause_id: str = Body(default=""),
    log_text: str = Body(default=""),
    changed_files: list[str] = Body(default=[]),
    test_results: dict[str, Any] = Body(default={}),
) -> dict[str, Any]:
    """Module 3: Generate a repair plan from a root cause analysis."""
    try:
        from intelligence.pipeline import IntelligencePipeline
        from repair.repair_planner import RepairPlanner

        pipeline = IntelligencePipeline()
        pipe_result = pipeline.run(
            log_text=log_text,
            changed_files=changed_files,
            test_results=test_results,
        )

        # Reconstruct a lightweight root-cause proxy
        rc_data = pipe_result.get("root_cause", {})
        evidence_dicts = pipe_result.get("evidence", [])

        class _RCProxy:
            class _Hyp:
                def __init__(self, d):
                    self.hypothesis_id = d.get("top_hypothesis", "")[:20]
                    self.description = d.get("top_hypothesis", "")
                    self.evidence_ids = []
            def __init__(self, d):
                self.confidence = d.get("confidence", 0.0)
                top = d.get("top_hypothesis")
                self.top_hypothesis = self._Hyp(d) if top else None

        rc_proxy = _RCProxy(rc_data)

        class _EvProxy:
            def __init__(self, d):
                self.source_file = d.get("related_file", "")
                self.normalized_payload = d

        ev_proxies = [_EvProxy(e) for e in evidence_dicts[:20]]

        planner = RepairPlanner()
        plan = planner.plan(
            root_cause_report=rc_proxy,
            evidence_records=ev_proxies,
            incident_id=incident_id,
        )
        planner.close()
        return plan.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Repair planning failed: {exc}") from exc


@router.get("/repair/plans")
async def list_repair_plans(limit: int = 20) -> list[dict[str, Any]]:
    """Module 3: List recent repair plans."""
    try:
        from repair.repair_store import RepairStore
        store = RepairStore()
        plans = store.get_recent_plans(limit=limit)
        store.close()
        return plans
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/repair/plans/{plan_id}")
async def get_repair_plan(plan_id: str) -> dict[str, Any]:
    """Module 3: Get a specific repair plan."""
    try:
        from repair.repair_store import RepairStore
        store = RepairStore()
        plan = store.get_plan(plan_id)
        store.close()
        if not plan:
            raise HTTPException(status_code=404, detail="Plan not found")
        return plan.model_dump()
    except HTTPException:
        raise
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


# ── Module 9: Autonomous Repair Pipeline endpoints ─────────────────────────────


@router.post("/repair/run")
async def run_repair_pipeline(
    log_text: str = Body(default=""),
    changed_files: list[str] = Body(default=[]),
    test_results: dict[str, Any] = Body(default={}),
    source: str = Body(default="manual"),
    _authorized: str = Depends(require_api_key),
) -> dict[str, Any]:
    """Module 9: Run the full autonomous repair pipeline end-to-end.

    Stages: Detection → Evidence → Root Cause → Repair Planning → Policy →
    Patch Generation → Pre-repair Snapshot → Apply to Disk → Validation →
    Rollback (if failed) → Memory Update → Resolved.

    Returns a structured result with the full incident lifecycle and a
    repair_report suitable for UI display.
    """
    try:
        from orchestrator import EngineeringOrchestrator

        def _run() -> dict[str, Any]:
            orch = EngineeringOrchestrator()
            try:
                return orch.run_full_pipeline(
                    log_text=log_text,
                    changed_files=changed_files,
                    test_results=test_results,
                    source=source,
                )
            finally:
                orch.close()

        return await run_in_threadpool(_run)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Repair pipeline failed: {exc}") from exc


@router.get("/repair/approvals")
async def list_pending_repair_approvals(
    _authorized: str = Depends(require_api_key),
) -> list[dict[str, Any]]:
    """List persisted repair requests that require an authorized decision."""
    from policies.repair_policy_engine import RepairPolicyEngine
    policy = RepairPolicyEngine()
    try:
        return await run_in_threadpool(policy.get_pending_approvals)
    finally:
        policy.close()


@router.post("/repair/approvals/{approval_id}/resolve")
async def resolve_repair_approval(
    approval_id: str,
    approved: bool = Body(..., embed=True),
    approver: str = Body(..., embed=True),
    note: str = Body("", embed=True),
    _authorized: str = Depends(require_api_key),
) -> dict[str, Any]:
    """Resolve approval and resume execution only after a real approved transition."""
    from orchestrator import EngineeringOrchestrator
    from policies.repair_policy_engine import RepairPolicyEngine

    policy = RepairPolicyEngine()
    try:
        resolved = await run_in_threadpool(
            policy.resolve_approval, approval_id, approved, note, approver
        )
        approval = policy.get_approval(approval_id) if resolved else None
    finally:
        policy.close()
    if not resolved:
        raise HTTPException(
            status_code=409,
            detail="Approval is missing, already resolved, or has no approver identity",
        )
    if not approved:
        from orchestrator import IncidentState
        orch = EngineeringOrchestrator()
        try:
            incident_id = approval["incident_id"]
            orch.record_stage(
                incident_id, "approval_resolution", "rejected",
                output_refs=[approval_id], metadata={"approver": approver.strip()},
            )
            orch.transition_state(incident_id, IncidentState.FAILED)
        finally:
            orch.close()
        return {"ok": True, "approval_id": approval_id, "status": "rejected"}

    orch = EngineeringOrchestrator()
    try:
        if not approval:
            raise HTTPException(status_code=404, detail="Approval not found")
        return await run_in_threadpool(
            orch.resume_approved_incident, approval["incident_id"], approver.strip()
        )
    finally:
        orch.close()


@router.get("/repair/incidents")
async def list_repair_incidents(limit: int = 50, state: str = "") -> list[dict[str, Any]]:
    """Module 9: List engineering incidents from the orchestrator."""
    try:
        from orchestrator import EngineeringOrchestrator
        orch = EngineeringOrchestrator()
        incidents = orch.get_incidents(state=state, limit=limit)
        orch.close()
        return incidents
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/repair/incidents/{incident_id}")
async def get_repair_incident_detail(incident_id: str) -> dict[str, Any]:
    """Module 9: Get a specific incident with all its stages and repair report."""
    try:
        import json as _json
        from orchestrator import EngineeringOrchestrator
        orch = EngineeringOrchestrator()
        incident = orch.get_incident(incident_id)
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        stages = orch.get_stages(incident_id)
        orch.close()

        # Extract repair_report from metadata JSON
        repair_report: dict[str, Any] = {}
        metadata_raw = incident.get("metadata", "{}")
        try:
            metadata = _json.loads(metadata_raw) if isinstance(metadata_raw, str) else metadata_raw
            repair_report = metadata.get("repair_report", {})
        except Exception:
            pass

        return {**incident, "stages": stages, "repair_report": repair_report}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/repair/health")
async def get_repair_system_health() -> dict[str, Any]:
    """Module 9: Get engineering system health (active incidents, locks, etc)."""
    try:
        from orchestrator import EngineeringOrchestrator
        orch = EngineeringOrchestrator()
        health = orch.get_system_health()
        orch.close()
        return health
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ── UDL SSE Stream endpoint ─────────────────────────────────────────────────
# Requirement 13: SSE Integration Between UDL and Dashboard
#
# This endpoint serves as the SSE_Bridge between the Python UDL backend and
# the dashboard. It polls the UDL SecurityState and streams `udl_state` events.
# The Node.js agent's existing /api/intelligence/stream endpoint can proxy
# this stream to forward UDL events to the dashboard alongside existing events.
#
# The sse_integration health field in USR's ModuleHealthRecord is set to
# 'healthy' only when BOTH conditions are true:
#   1. The SSE connection from Node.js to port 8180 is active
#   2. At least one udl_state event has been delivered to a client in the last 60s


@router.get("/udl/stream")
async def udl_sse_stream():
    """SSE stream of UDL SecurityState updates.

    Emits `udl_state` events containing the current security posture,
    active incident count, active subsystems, and risk level.

    Also emits `udl_event` events for individual UnifiedSecurityEvents
    published by any UDL subsystem.
    """
    import asyncio
    import json as _json
    from fastapi.responses import StreamingResponse

    async def _stream():
        # Try to get the UDL instance from app state
        # This is set by main.py when UDLCore is initialised
        import inspect
        frame = inspect.currentframe()
        udl = None
        # The app state is accessible via the request context, but since we're
        # in a simple endpoint we'll use a module-level singleton instead.
        try:
            from udl.api.routes import _event_bus, _udl_store, _usr_ref
        except ImportError:
            pass

        # Use the UDL API routes' shared instances if available
        try:
            from udl.api.routes import _event_bus as bus, _udl_store as store
            if bus is None or store is None:
                yield f"event: udl_disconnected\ndata: {json.dumps({'reason': 'UDL not initialized'})}\n\n"
                return
        except ImportError:
            yield f"event: udl_disconnected\ndata: {json.dumps({'reason': 'UDL module not available'})}\n\n"
            return

        # Track last event ID for incremental delivery
        last_event_id = 0
        last_state_ts = 0.0

        # Send initial connection confirmation
        yield ": connected to UDL SSE stream\n\n"

        # Mark SSE as active on USR if we can access it
        try:
            from udl.api.routes import _policy_store, _udl_store
            # Import USR from udl_core if available via app state
            pass
        except Exception:
            pass

        while True:
            try:
                # 1. Poll for new UDL events
                events = bus.get_events(limit=20)
                for ev in events:
                    if (ev.get("id", 0) if "id" in ev else 0) > last_event_id:
                        eid = ev.get("event_id", ev.get("id", 0))
                        last_event_id = max(last_event_id, ev.get("id", 0) if "id" in ev else 0)
                        yield f"event: udl_event\ndata: {_json.dumps(ev, default=str)}\n\n"

                # 2. Poll SecurityState and emit udl_state every 5 seconds
                state = store.get_latest_security_state()
                if state:
                    state_data = {
                        "security_posture": state.get("posture", "unknown"),
                        "active_incident_count": state.get("active_incidents", 0),
                        "active_subsystems": state.get("active_subsystems", []),
                        "risk_level": state.get("risk_level", "low"),
                        "event_timestamp": state.get("timestamp", ""),
                    }
                    yield f"event: udl_state\ndata: {_json.dumps(state_data, default=str)}\n\n"

                await asyncio.sleep(5)
            except asyncio.CancelledError:
                break
            except Exception:
                yield f"event: udl_disconnected\ndata: {json.dumps({'reason': 'polling error'})}\n\n"
                await asyncio.sleep(10)

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 1 — SYSTEM DIGITAL TWIN  (component registry + graph + change history)
# Routes under /api/engineering/twin/*
# These augment the existing /digital-twin/* endpoints with per-component
# identity, search, dependency queries, change history, and discovery status.
# ═══════════════════════════════════════════════════════════════════════════════

from fastapi import Query as _Query


def _get_twin_service():
    """Return the process-level DigitalTwinService, running discovery if needed."""
    from digital_twin.service import get_service
    svc = get_service()
    # Run discovery on first call if no components are registered yet.
    if svc.get_status().total_components == 0:
        try:
            svc.discover()
        except Exception as _exc:
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "Module 1 twin auto-discovery failed (non-fatal): %s", _exc
            )
    return svc


@router.post("/twin/discover")
async def twin_discover() -> dict[str, Any]:
    """Module 1: Trigger a full Digital Twin discovery scan.

    Runs bounded file discovery over the AISS repo, performs Python AST
    structural analysis, builds the component identity graph, tracks changes,
    and emits events.  Returns the resulting DiscoveryStatus.
    """
    from digital_twin.service import get_service
    svc = get_service()
    try:
        status = svc.discover()
        return status.model_dump()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Twin discovery failed: {exc}") from exc


@router.get("/twin/status")
async def twin_status() -> dict[str, Any]:
    """Module 1: Get current discovery engine status (no scan triggered)."""
    from digital_twin.service import get_service
    svc = get_service()
    return svc.get_status().model_dump()


@router.get("/twin/graph")
async def twin_graph() -> dict[str, Any]:
    """Module 1: Get the full component dependency graph (nodes + edges).

    Returns a JSON-serialisable NetworkX graph snapshot with:
      - nodes: component records with type, path, language, states
      - edges: typed relationships with evidence and confidence
    """
    svc = _get_twin_service()
    try:
        return svc.get_graph_snapshot()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/twin/components/{component_id}")
async def twin_get_component(component_id: str) -> dict[str, Any]:
    """Module 1: Get full detail for a specific component by its stable ID.

    The ID is the 16-character hex token generated during discovery from
    the component's type + path + name.  Returns 404 if unknown.
    """
    svc = _get_twin_service()
    try:
        comp = svc.get_component(component_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if comp is None:
        raise HTTPException(status_code=404, detail=f"Component not found: {component_id!r}")
    return comp.model_dump(mode="json")


@router.get("/twin/components/{component_id}/dependencies")
async def twin_get_dependencies(
    component_id: str,
    depth: int = _Query(default=1, ge=1, le=10),
) -> list[dict[str, Any]]:
    """Module 1: Get components that *component_id* depends on.

    ``depth=1`` returns direct dependencies; higher values traverse
    transitively (bounded at 10).
    """
    svc = _get_twin_service()
    try:
        summaries = svc.get_dependencies(component_id, depth=depth)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [s.model_dump(mode="json") for s in summaries]


@router.get("/twin/components/{component_id}/dependents")
async def twin_get_dependents(
    component_id: str,
    depth: int = _Query(default=1, ge=1, le=10),
) -> list[dict[str, Any]]:
    """Module 1: Get components that depend on *component_id*."""
    svc = _get_twin_service()
    try:
        summaries = svc.get_dependents(component_id, depth=depth)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [s.model_dump(mode="json") for s in summaries]


@router.get("/twin/components/{component_id}/children")
async def twin_get_children(component_id: str) -> list[dict[str, Any]]:
    """Module 1: Get direct structural children (CONTAINS relationships)."""
    svc = _get_twin_service()
    try:
        summaries = svc.get_children(component_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [s.model_dump(mode="json") for s in summaries]


@router.get("/twin/components/{component_id}/events")
async def twin_get_component_events(
    component_id: str,
    limit: int = _Query(default=50, ge=1, le=500),
    offset: int = _Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    """Module 1: Get Twin events for a specific component."""
    svc = _get_twin_service()
    try:
        return svc.get_component_events(component_id, limit=limit, offset=offset)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/twin/events")
async def twin_get_events(
    limit: int = _Query(default=100, ge=1, le=500),
    event_type: str | None = None,
    severity: str | None = None,
) -> list[dict[str, Any]]:
    """Module 1: Get recent Digital Twin events across all components."""
    svc = _get_twin_service()
    return svc.get_recent_events(limit=limit, event_type=event_type, severity=severity)


@router.get("/twin/changes")
async def twin_get_changes(
    limit: int = _Query(default=50, ge=1, le=500),
) -> list[dict[str, Any]]:
    """Module 1: Get file change history detected during discovery."""
    svc = _get_twin_service()
    return svc.get_change_history(limit=limit)


@router.get("/twin/search")
async def twin_search(
    q: str = _Query(default="", max_length=200),
    type: str | None = None,
    limit: int = _Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    """Module 1: Search components by name, path, or qualified name.

    Parameters
    ----------
    q:
        Case-insensitive search term (substring match).
    type:
        Optional ComponentType filter (e.g. "file", "class", "function").
    limit:
        Maximum results to return (default 50, max 200).
    """
    if not q.strip():
        return []
    svc = _get_twin_service()
    results = svc.search(query=q, component_type=type, limit=limit)
    return [
        {
            "component": r.component.model_dump(mode="json"),
            "score": r.score,
            "match_field": r.match_field,
        }
        for r in results
    ]


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 1.1 — LIVE INCREMENTAL DIGITAL TWIN  (new routes)
# /api/engineering/twin/watcher/*  — watcher control + status
# /api/engineering/twin/patch      — manual patch trigger
# /api/engineering/twin/patches    — patch history
# /api/engineering/twin/benchmark  — full vs incremental timing comparison
# /api/engineering/twin/live       — SSE stream of patch + file-change events
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/twin/watcher")
async def twin_watcher_status() -> dict[str, Any]:
    """Module 1.1: Get live file watcher status."""
    from digital_twin.service import get_service
    svc = get_service()
    return svc.watcher_status()


@router.post("/twin/watcher/start")
async def twin_watcher_start() -> dict[str, Any]:
    """Module 1.1: Start the live file watcher.

    The watcher connects watchfiles events to the incremental graph updater.
    After this call, any file edit inside the project root will trigger an
    incremental patch within ~500 ms (debounce window).
    """
    from digital_twin.service import get_service
    svc = get_service()
    if svc.watcher_status().get("monitoring_active"):
        return {"started": False, "reason": "already_active", **svc.watcher_status()}
    svc.start_watching()
    return {"started": True, **svc.watcher_status()}


@router.post("/twin/watcher/stop")
async def twin_watcher_stop() -> dict[str, Any]:
    """Module 1.1: Stop the live file watcher."""
    from digital_twin.service import get_service
    svc = get_service()
    svc.stop_watching()
    return {"stopped": True, **svc.watcher_status()}


@router.post("/twin/patch")
async def twin_manual_patch(
    files: list[str] = Body(default=[]),
    change_type: str = Body(default="modified"),
) -> dict[str, Any]:
    """Module 1.1: Manually trigger an incremental patch for specific files.

    Useful for testing incremental updates without editing files.
    ``files`` is a list of absolute paths.
    ``change_type`` is ``"added"``, ``"modified"``, or ``"deleted"``.
    """
    from digital_twin.service import get_service
    if not files:
        raise HTTPException(status_code=400, detail="files list must not be empty")
    allowed_types = {"added", "modified", "deleted"}
    if change_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail=f"change_type must be one of {sorted(allowed_types)}"
        )
    svc = get_service()
    try:
        changed = [(f, change_type) for f in files[:50]]  # cap at 50 per request
        results = svc.patch(changed)
        return {
            "patched": len(results),
            "results": [
                {
                    "file": r.file_path,
                    "change_type": r.change_type,
                    "nodes_added": r.nodes_added,
                    "nodes_removed": r.nodes_removed,
                    "edges_added": r.edges_added,
                    "edges_removed": r.edges_removed,
                    "parse_errors": r.parse_errors,
                    "duration_ms": r.duration_ms,
                }
                for r in results
            ],
            "status": svc.get_status().model_dump(),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/twin/patches")
async def twin_patch_history(
    limit: int = _Query(default=50, ge=1, le=500),
) -> list[dict[str, Any]]:
    """Module 1.1: Get incremental patch event history."""
    from digital_twin.service import get_service
    svc = get_service()
    return svc.get_patch_history(limit=limit)


@router.get("/twin/benchmark")
async def twin_benchmark() -> dict[str, Any]:
    """Module 1.1: Measure full rebuild vs incremental patch timing.

    Runs a full discover() and then a no-op patch() on a single file,
    returning measured durations for both.  Uses real AISS source files.
    No files are modified.
    """
    import time as _time
    from pathlib import Path as _Path
    from digital_twin.service import get_service

    svc = get_service()

    # Full rebuild
    t0 = _time.perf_counter()
    status = svc.discover()
    full_ms = int((_time.perf_counter() - t0) * 1000)

    # Pick the first Python file in the registry for the incremental test
    sample_path: str | None = None
    with svc._lock:
        for comp in svc._components.values():
            if (comp.source_path and comp.source_path.endswith(".py")
                    and _Path(comp.source_path).is_file()):
                sample_path = comp.source_path
                break

    incremental_ms: int | None = None
    patch_result: dict[str, Any] = {}
    if sample_path:
        t1 = _time.perf_counter()
        results = svc.patch([(sample_path, "modified")])
        incremental_ms = int((_time.perf_counter() - t1) * 1000)
        if results:
            r = results[0]
            patch_result = {
                "file": _Path(sample_path).name,
                "nodes_added": r.nodes_added,
                "nodes_removed": r.nodes_removed,
                "edges_added": r.edges_added,
                "duration_ms": r.duration_ms,
            }

    speedup = round(full_ms / incremental_ms, 1) if incremental_ms else None
    return {
        "full_rebuild_ms": full_ms,
        "incremental_patch_ms": incremental_ms,
        "speedup_factor": speedup,
        "components": status.total_components,
        "relationships": status.total_relationships,
        "files_scanned": status.total_files_scanned,
        "sample_patch": patch_result,
    }


@router.get("/twin/live")
async def twin_live_stream():
    """Module 1.1: SSE stream of real-time Digital Twin events.

    Emits three event types:
      ``twin_patch``  — incremental patch applied (file added/modified/deleted)
      ``twin_change`` — file change detected
      ``twin_status`` — periodic status heartbeat (every 10 s)

    The stream runs as long as the client is connected.
    Authentication is handled by the existing Node.js proxy layer
    (X-AISS-Token).  No secrets are included in event payloads.

    Frontend usage:
      new EventSource('/api/engineering/twin/live')
    """
    import asyncio
    import json as _json
    from fastapi.responses import StreamingResponse
    from digital_twin.service import get_service

    async def _stream():
        svc = get_service()
        last_rowid = svc._event_store.latest_rowid()
        heartbeat_count = 0

        yield ": connected to twin live stream\n\n"

        while True:
            try:
                events, last_rowid = svc._event_store.after(
                    last_rowid,
                    limit=200,
                    event_types=("incremental_patch", "file_change"),
                )
                for ev in events:
                    etype = ev.get("event_type", "")
                    if etype == "incremental_patch":
                        payload = {
                            "event_type": "twin_patch",
                            "file": (ev.get("metadata") or {}).get("path",
                                     (ev.get("metadata") or {}).get("file_path", "")),
                            "change_type": (ev.get("metadata") or {}).get("change_type", ""),
                            "nodes_added": (ev.get("metadata") or {}).get("nodes_added", 0),
                            "nodes_removed": (ev.get("metadata") or {}).get("nodes_removed", 0),
                            "duration_ms": (ev.get("metadata") or {}).get("duration_ms", 0),
                            "timestamp": ev.get("timestamp", ""),
                        }
                        yield f"event: twin_patch\ndata: {_json.dumps(payload, default=str)}\n\n"
                    elif etype == "file_change":
                        payload = {
                            "event_type": "twin_change",
                            "path": (ev.get("metadata") or {}).get("path", ""),
                            "change_type": (ev.get("metadata") or {}).get("change_type", ""),
                            "timestamp": ev.get("timestamp", ""),
                        }
                        yield f"event: twin_change\ndata: {_json.dumps(payload, default=str)}\n\n"
                # Heartbeat every ~10 s (5 polls × 2 s)
                heartbeat_count += 1
                if heartbeat_count % 5 == 0:
                    status = svc.get_status()
                    ws = svc.watcher_status()
                    heartbeat = {
                        "event_type": "twin_status",
                        "components": status.total_components,
                        "relationships": status.total_relationships,
                        "monitoring_active": ws.get("monitoring_active", False),
                        "last_event_at": ws.get("last_event_at"),
                        "total_patches": ws.get("total_patches", 0),
                    }
                    yield f"event: twin_status\ndata: {_json.dumps(heartbeat, default=str)}\n\n"

                await asyncio.sleep(2)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(5)

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
