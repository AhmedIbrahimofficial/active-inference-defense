"""AISS Engineering Agent — main entry point.

Provides both a CLI interface and a FastAPI server for the autonomous
engineering and quality assurance layer.

Phase A: Source discovery, feature inventory, dependency mapping,
persistent registry, test discovery, safe test orchestration, and
engineering health reports.
Phase B: Intelligence layer integration — context building, knowledge
graph, reasoning engine, and confidence scoring wired into every scan.
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Any

from fastapi import FastAPI

from api.routes import router
from config import config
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


def run_scan() -> tuple[FeatureInventory, object, object]:
    """Run a full discovery scan.

    Returns:
        A tuple of (inventory, dependency_graph, health_report).
    """
    start = time.time()

    # 1. Source scanning
    print("[1/6] Scanning source files...")
    scanner = SourceScanner()
    source_files = scanner.scan()
    manifests = scanner.scan_manifests()
    print(f"      Found {len(source_files)} source files, {len(manifests)} manifests")

    # 2. Feature discovery
    print("[2/6] Parsing source files with tree-sitter...")
    discovery = FeatureDiscovery()
    functions, classes, imports = discovery.discover_all(source_files)
    print(f"      Found {len(functions)} functions, {len(classes)} classes, {len(imports)} imports")

    # 3. Route discovery
    print("[3/6] Discovering routes...")
    route_discovery = RouteDiscovery()
    routes = route_discovery.discover_all(source_files)
    print(f"      Found {len(routes)} routes")

    # 4. Test discovery (both AISS app tests and engineering agent tests)
    print("[4/7] Discovering test files...")
    orchestrator = TestOrchestrator()
    aiss_tests, agent_tests = orchestrator.discover_all_tests(source_files)
    print(f"      Found {len(aiss_tests)} AISS app test files, {len(agent_tests)} engineering agent test files")

    # 5. Dependency analysis
    print("[5/7] Analyzing dependencies...")
    dep_analyzer = DependencyAnalyzer()
    dependencies = dep_analyzer.parse_manifests(manifests)
    graph, dep_edges = dep_analyzer.build_import_graph(source_files, imports)
    stats = dep_analyzer.get_graph_stats(graph)
    print(f"      Found {len(dependencies)} declared dependencies, {stats['nodes']} graph nodes, {stats['edges']} edges")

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

    # 7. Generate health report with coverage
    print("[6/7] Measuring code coverage...")
    from discovery.coverage_analyzer import CoverageAnalyzer
    coverage_analyzer = CoverageAnalyzer()
    coverage_data = coverage_analyzer.measure_python_coverage()
    print(f"      Python coverage: {coverage_data.python_line_coverage:.1f}% ({coverage_data.python_files_covered}/{coverage_data.python_files_total} files)")

    print("[7/7] Generating health report...")
    health_reporter = HealthReporter()
    vitest_exists = (config.project_root / config.vitest_config).exists()
    pytest_exists = (config.agent_dir / "pyproject.toml").exists()
    report = health_reporter.generate_report(
        inventory, graph, vitest_exists, pytest_exists, coverage_data
    )

    # Persist to registry and memory
    registry = FeatureRegistry()
    scan_id = registry.save_scan(inventory)
    print(f"      Saved scan run #{scan_id} to registry")

    memory = EngineeringMemory()
    memory.save_health_report(report)
    memory.record_event("scan_complete", {
        "scan_run_id": scan_id,
        "source_files": len(source_files),
        "functions": len(functions),
        "routes": len(routes),
        "aiss_app_tests": len(aiss_tests),
        "agent_tests": len(agent_tests),
        "coverage": coverage_data.python_line_coverage,
        "duration_ms": duration_ms,
    })
    registry.close()
    memory.close()

    print()
    print(health_reporter.format_report_text(report))

    # ── Intelligence analysis ──────────────────────────────────────────
    print("[+]  Running intelligence analysis...")
    intelligence_result = _run_intelligence(inventory, report)
    _print_intelligence_summary(intelligence_result)

    return inventory, graph, report


def _run_intelligence(inventory: FeatureInventory, report: Any) -> dict[str, Any]:
    """Build context from the scan and run IntelligenceCore.analyze()."""
    core = IntelligenceCore()
    try:
        core.initialize()
        ctx = inventory_to_context(inventory, health_report=report)
        result = core.analyze(ctx.model_dump())
    except Exception as exc:
        print(f"      [intelligence] Error: {exc}")
        return {"status": "error", "error": str(exc)}
    finally:
        core.shutdown()
    return result


def _print_intelligence_summary(result: dict[str, Any]) -> None:
    """Print a compact intelligence result summary."""
    status = result.get("status", "unknown")
    confidence = result.get("confidence", 0.0)
    band = result.get("confidence_band", "?")
    top = result.get("top_hypothesis")
    warnings = result.get("warnings", [])

    print(f"      Status     : {status.upper()}")
    print(f"      Confidence : {confidence:.2f}  [{band}]")
    if top:
        print(f"      Top finding: {top.get('label', top.get('hypothesis_id', '?'))}")
        print(f"                   score={top.get('score', 0):.2f}  evidence={len(top.get('evidence_ids', []))}")
    for w in warnings:
        print(f"      [warn] {w}")


def run_tests() -> None:
    """Run all available test suites."""
    print("Running test suites...")
    orchestrator = TestOrchestrator()
    summary = orchestrator.run_all()

    print()
    for result in summary.results:
        status_icon = "PASS" if result.status.value == "passed" else "FAIL" if result.status.value == "failed" else "SKIP"
        print(f"  [{status_icon}] {result.suite_name}: {result.passed} passed, {result.failed} failed, {result.skipped} skipped ({result.duration_ms}ms)")
        if result.error_message:
            print(f"        {result.error_message}")

    print()
    print(f"Overall: {summary.overall_status.value.upper()}")
    print(f"  Suites:  {summary.total_suites}")
    print(f"  Tests:   {summary.total_tests}")
    print(f"  Passed:  {summary.total_passed}")
    print(f"  Failed:  {summary.total_failed}")
    print(f"  Errors:  {summary.total_errors}")
    print(f"  Skipped: {summary.total_skipped}")
    print(f"  Time:    {summary.total_duration_ms}ms")


def serve(
    host: str = "127.0.0.1",
    port: int = 8180,
    start_twin_watcher: bool = True,
) -> None:
    """Start the FastAPI server."""
    import uvicorn

    from observability.middleware import ObservabilityMiddleware
    from observability.service import get_service
    from provisioning.api import router as database_router
    from provisioning.provisioner import ensure_database_ready

    readiness = ensure_database_ready()
    print(f"  DB   {readiness.path} ready ({readiness.table_count} tables)")
    observability = get_service()

    app = FastAPI(
        title="AISS Engineering Agent",
        description="Autonomous engineering and QA layer for the AISS project",
        version="0.1.0",
    )
    app.add_middleware(ObservabilityMiddleware, service=observability)
    app.state.observability_service = observability
    app.include_router(router)
    app.include_router(database_router)

    from observability.api import router as observability_router
    app.include_router(observability_router)

    @app.on_event("startup")
    async def _twin_startup() -> None:
        import asyncio
        from digital_twin.service import get_service

        try:
            observability.start()
            udl = getattr(app.state, "udl", None)
            if udl is not None:
                observability.attach_udl(udl)
        except Exception as exc:
            observability.record_failure("startup", exc)
            print(f"  [WARN] Observability startup degraded: {exc}")

        twin_service = get_service()
        app.state.twin_service = twin_service
        if twin_service.get_status().total_components == 0:
            await asyncio.to_thread(twin_service.discover)
        if start_twin_watcher:
            twin_service.start_watching()

    @app.on_event("shutdown")
    async def _twin_shutdown() -> None:
        twin_service = getattr(app.state, "twin_service", None)
        if twin_service:
            twin_service.stop_watching()

    # ── UDL integration ──────────────────────────────────────────────
    try:
        from udl.udl_core import UDLCore
        from udl.api.routes import router as udl_router, init_udl
        from udl.logging_utils import configure_udl_logging

        # Phase 7: configure structured correlation logging for all udl.* loggers
        configure_udl_logging(level=__import__("logging").INFO)

        udl = UDLCore()
        udl.start()
        init_udl(udl.event_bus, udl.policy_store, udl.udl_store, udl_core=udl)
        app.include_router(udl_router)

        # Expose udl instance on app state so SSE stream endpoint can access it
        app.state.udl = udl

        @app.on_event("shutdown")
        def _udl_shutdown() -> None:
            udl.stop()

        print("  GET  /api/udl/state                           - UDL SecurityState")
        print("  GET  /api/udl/events                          - UDL event log")
        print("  GET  /api/udl/incidents                       - Active incidents")
        print("  GET  /api/udl/health                          - Subsystem health")
        print("  GET  /api/udl/stats                           - Aggregate stats")
        print("  POST /api/udl/emergency-stop                  - Emergency stop")
        print("  GET  /api/udl/policy/audit                    - Policy audit trail")
        print("  GET  /api/udl/policy/permissions              - Permission levels")
        print()
    except Exception as _udl_exc:
        import logging as _logging
        _logging.getLogger(__name__).warning("UDL startup failed (non-fatal): %s", _udl_exc)
    # ────────────────────────────────────────────────────────────────

    @app.on_event("shutdown")
    def _observability_shutdown() -> None:
        observability.close()

    print(f"AISS Engineering Agent API starting on http://{host}:{port}")
    print("Endpoints:")
    print("  GET  /api/engineering/health                  - Health report")
    print("  GET  /api/engineering/health/text             - Human-readable report")
    print("  POST /api/engineering/scan                    - Trigger new scan")
    print("  GET  /api/engineering/features                - Feature inventory")
    print("  GET  /api/engineering/features/*              - Source files, functions, classes, routes")
    print("  GET  /api/engineering/dependencies            - Dependency info")
    print("  GET  /api/engineering/dependencies/graph      - Dependency graph")
    print("  GET  /api/engineering/tests                   - Test discovery")
    print("  POST /api/engineering/tests/run               - Run tests")
    print("  POST /api/engineering/intelligence/analyze    - Intelligence reasoning pipeline")
    print("  GET  /api/engineering/intelligence/status     - Intelligence subsystem status")
    print("  POST /api/engineering/diagnosis/analyze-log  - Log pattern extraction")
    print("  POST /api/engineering/diagnosis/root-cause   - Root cause analysis")
    print("  GET  /api/engineering/memory/*                - Memory events and history")
    print("  GET  /api/engineering/observability/overview  - Unified telemetry and self-health")
    print("  GET  /api/engineering/observability/stream    - Live logs, metrics, traces, events, health")
    print("  GET  /api/engineering/database/status        - Database readiness")
    print("  POST /api/engineering/database/provision     - Idempotent database provisioning")
    print()

    # Use high-performance loops/parsers when available
    uvicorn_kwargs: dict[str, Any] = {"host": host, "port": port}
    try:
        import uvloop  # type: ignore[import-not-found]

        uvicorn_kwargs["loop"] = "uvloop"
        print("[perf] uvloop event loop enabled")
    except ImportError:
        pass
    try:
        import httptools  # type: ignore[import-not-found]  # noqa: F841

        uvicorn_kwargs["http"] = "httptools"
        print("[perf] httptools HTTP parser enabled")
    except ImportError:
        pass

    uvicorn.run(app, **uvicorn_kwargs)


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="AISS Engineering Agent — autonomous engineering and QA layer"
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    subparsers.add_parser("scan", help="Run a full discovery scan and generate health report")
    subparsers.add_parser("test", help="Run all available test suites")
    subparsers.add_parser("serve", help="Start the FastAPI API server")
    subparsers.add_parser("start", help="Start everything: scan + server + monitor (recommended)")

    analyze_p = subparsers.add_parser("analyze", help="Analyze a log message or error")
    analyze_p.add_argument("text", nargs="?", default="", help="Log text or error to analyze")
    analyze_p.add_argument("--files", nargs="*", metavar="FILE", help="Related changed files")

    args = parser.parse_args()

    if args.command == "scan":
        run_scan()
    elif args.command == "test":
        run_tests()
    elif args.command == "serve":
        serve(config.api_host, config.api_port)
    elif args.command == "start":
        # Delegate to aiss_start.py full mode
        import subprocess
        subprocess.run([sys.executable, "aiss_start.py"], check=False)
    elif args.command == "analyze":
        from aiss_start import do_analyze
        do_analyze(args.text or "", args.files)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
