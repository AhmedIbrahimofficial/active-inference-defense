"""AISS CLI — installed entry point for the `aiss` command.

Provides the full command-line interface after `pip install -e .` or
`pip install .` from the aiss-engineering-agent directory.

Usage::

    aiss --help
    aiss scan
    aiss analyze [TEXT] [--files FILE ...]
    aiss test
    aiss serve [--host HOST] [--port PORT]
    aiss start
    aiss beat [--interval SECONDS] [--once]
    aiss heal [TEXT] [--files FILE ...]
    aiss status

Every command performs its advertised function.  No command merely prints
a success message without doing real work.

Configuration is read from environment variables and the existing
AgentConfig.  Exit codes are consistent:
    0 — success
    1 — user error (bad arguments, missing config)
    2 — runtime error (operation failed)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

# Force UTF-8 output on Windows consoles so Unicode symbols don't crash
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass

# ── Ensure the agent directory is importable in both installed and dev modes ──
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

logger = logging.getLogger(__name__)


# ── Logging setup ──────────────────────────────────────────────────────────


def _configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


# ── Individual command implementations ────────────────────────────────────────


def cmd_scan(args: argparse.Namespace) -> int:
    """Run a full discovery scan and generate a health report."""
    from main import run_scan
    try:
        run_scan()
        return 0
    except Exception as exc:
        print(f"[ERROR] scan failed: {exc}", file=sys.stderr)
        logger.debug("scan exception", exc_info=True)
        return 2


def cmd_analyze(args: argparse.Namespace) -> int:
    """Analyze a log message or error through the intelligence pipeline."""
    from intelligence.pipeline import IntelligencePipeline

    text: str = args.text or ""
    files: list[str] = args.files or []

    if not text and not files:
        print("[WARN] No text or files provided — running empty analysis")

    try:
        pipeline = IntelligencePipeline()
        result = pipeline.run(
            log_text=text,
            changed_files=files,
            test_results={},
        )

        status = result.get("status", "unknown").upper()
        rc = result.get("root_cause", {})
        confidence = rc.get("confidence", 0.0)
        top = rc.get("top_hypothesis", "none")
        evidence = result.get("evidence", [])

        print(f"Status     : {status}")
        print(f"Confidence : {confidence:.2f}")
        print(f"Top finding: {top}")
        print(f"Evidence   : {len(evidence)} record(s)")

        if result.get("stage_errors"):
            print("Stage errors:")
            for stage, err in result["stage_errors"].items():
                print(f"  {stage}: {err}")

        return 0 if result.get("status") not in ("error",) else 2
    except Exception as exc:
        print(f"[ERROR] analyze failed: {exc}", file=sys.stderr)
        logger.debug("analyze exception", exc_info=True)
        return 2


def cmd_test(args: argparse.Namespace) -> int:
    """Run all available test suites."""
    from main import run_tests
    try:
        run_tests()
        return 0
    except Exception as exc:
        print(f"[ERROR] test failed: {exc}", file=sys.stderr)
        logger.debug("test exception", exc_info=True)
        return 2


def cmd_serve(args: argparse.Namespace) -> int:
    """Start the FastAPI engineering agent server."""
    from main import serve
    from config import config

    host = args.host or os.environ.get("AISS_HOST", config.api_host)
    port = int(args.port or os.environ.get("AISS_PORT", config.api_port))

    try:
        serve(host=host, port=port)
        return 0
    except Exception as exc:
        print(f"[ERROR] serve failed: {exc}", file=sys.stderr)
        logger.debug("serve exception", exc_info=True)
        return 2


def cmd_start(args: argparse.Namespace) -> int:
    """Start everything: scan + server + monitor (recommended for production)."""
    import threading
    from config import config
    from provisioning.provisioner import ProvisioningError, ensure_database_ready

    print("AISS starting (scan → serve + monitor)...")
    try:
        report = ensure_database_ready()
        print(f"[+] Database ready: {report.path} ({report.table_count} tables)")
    except ProvisioningError as exc:
        print(f"[ERROR] Database is not ready: {exc}", file=sys.stderr)
        return 2

    # Run initial scan in the foreground
    try:
        from main import run_scan
        run_scan()
    except Exception as exc:
        print(f"[WARN] Initial scan failed: {exc}")

    # Start the monitor in a background thread
    monitor_thread = None
    try:
        from monitor import ContinuousMonitor
        mon = ContinuousMonitor()
        mon.build_baseline()

        monitor_thread = threading.Thread(target=mon.start, daemon=True, name="aiss-monitor")
        monitor_thread.start()
        print("[+] File monitor started in background")
    except Exception as exc:
        print(f"[WARN] Monitor startup failed (continuing without monitor): {exc}")

    # Start the API server (blocks until shutdown)
    return cmd_serve(args)


def cmd_beat(args: argparse.Namespace) -> int:
    """Start/run the heartbeat monitor.

    Periodically checks health of configured project components, monitors
    agent and service availability, detects stalled tasks, and triggers
    diagnostic workflows when faults are detected.
    """
    from heartbeat import HeartbeatMonitor

    interval = int(args.interval or os.environ.get("AISS_BEAT_INTERVAL", "30"))
    once = getattr(args, "once", False)

    try:
        monitor = HeartbeatMonitor(interval_seconds=interval)
        if once:
            report = monitor.run_once()
            _print_beat_report(report)
            return 0 if report.get("overall") in ("ok", "degraded") else 2
        else:
            print(f"AISS heartbeat monitor starting (interval={interval}s, Ctrl-C to stop)")
            monitor.run()
            return 0
    except KeyboardInterrupt:
        print("\nHeartbeat monitor stopped.")
        return 0
    except Exception as exc:
        print(f"[ERROR] beat failed: {exc}", file=sys.stderr)
        logger.debug("beat exception", exc_info=True)
        return 2


def cmd_heal(args: argparse.Namespace) -> int:
    """Run the autonomous repair pipeline on the given log text / changed files."""
    from orchestrator import EngineeringOrchestrator

    text: str = args.text or ""
    files: list[str] = args.files or []

    if not text and not files:
        print("[ERROR] Provide log text and/or --files to analyze", file=sys.stderr)
        return 1

    try:
        orch = EngineeringOrchestrator()
        result = orch.run_full_pipeline(
            log_text=text,
            changed_files=files,
            source="cli_heal",
        )
        orch.close()

        inc_id = result.get("incident_id", "?")
        final = result.get("final_state", "unknown")
        success = result.get("success", False)
        errors = result.get("errors", [])

        print(f"Incident : {inc_id}")
        print(f"State    : {final.upper()}")
        print(f"Success  : {success}")

        stages = result.get("stages", {})
        for name, info in stages.items():
            if isinstance(info, dict):
                print(f"  Stage {name}: {info}")

        if errors:
            print("Errors:")
            for e in errors:
                print(f"  - {e}")

        return 0 if success else 2
    except Exception as exc:
        print(f"[ERROR] heal failed: {exc}", file=sys.stderr)
        logger.debug("heal exception", exc_info=True)
        return 2


def cmd_db_provision(args: argparse.Namespace) -> int:
    """Create or upgrade the configured local database without replacing data."""
    from provisioning.provisioner import ProvisioningError, provision_database

    try:
        report = provision_database(args.db_path)
    except ProvisioningError as exc:
        print(f"[ERROR] database provisioning refused: {exc}", file=sys.stderr)
        return 2
    print(f"Database: {report.path}")
    print(f"Ready   : {'yes' if report.ready else 'no'}")
    print(f"Created : {'yes' if report.created else 'no'}")
    if report.backup_path:
        print(f"Backup  : {report.backup_path}")
    for warning in report.warnings:
        print(f"[WARN] {warning}")
    for error in report.errors:
        print(f"[ERROR] {error}", file=sys.stderr)
    return 0 if report.ready else 2


def cmd_db_status(args: argparse.Namespace) -> int:
    """Check database connectivity, required schemas, and integrity."""
    from provisioning.provisioner import database_status

    report = database_status(args.db_path)
    print(f"Database : {report.path}")
    print(f"Engine   : {report.engine}")
    print(f"Ready    : {'yes' if report.ready else 'no'}")
    print(f"Tables   : {report.table_count}")
    print(f"Journal  : {report.journal_mode or 'unknown'}")
    print(f"Integrity: {report.quick_check or 'unavailable'}")
    for warning in report.warnings:
        print(f"[WARN] {warning}")
    for error in report.errors:
        print(f"[ERROR] {error}", file=sys.stderr)
    return 0 if report.ready else 2


def cmd_status(args: argparse.Namespace) -> int:
    """Show current system status: active incidents, heartbeat, component health."""
    from heartbeat import HeartbeatMonitor
    from orchestrator import EngineeringOrchestrator

    exit_code = 0

    # Orchestrator system health
    try:
        orch = EngineeringOrchestrator()
        health = orch.get_system_health()
        orch.close()

        print("=== Engineering System Status ===")
        print(f"  Active incidents     : {health.get('active_incidents', 0)}")
        print(f"  Pending approvals    : {health.get('pending_approvals', 0)}")
        print(f"  Failed operations    : {health.get('failed_operations', 0)}")
        print(f"  Resolved incidents   : {health.get('resolved_incidents', 0)}")
        print(f"  Active file locks    : {health.get('active_locks', 0)}")
        print(f"  Total stages executed: {health.get('total_stages_executed', 0)}")
        print()

        mh = health.get("module_health", {})
        if mh:
            print("Module health:")
            for mod, status in mh.items():
                icon = "[OK]" if status == "available" else "[--]"
                print(f"  {icon} {mod}: {status}")
            print()
    except Exception as exc:
        print(f"[WARN] Could not read orchestrator health: {exc}")
        exit_code = 2

    # Heartbeat status (last check)
    try:
        monitor = HeartbeatMonitor()
        report = monitor.run_once()
        _print_beat_report(report)
        if report.get("overall") == "critical":
            exit_code = max(exit_code, 2)
    except Exception as exc:
        print(f"[WARN] Could not run heartbeat check: {exc}")

    return exit_code


def _print_beat_report(report: dict) -> None:
    """Print a heartbeat report in a human-readable format."""
    overall = report.get("overall", "unknown").upper()
    timestamp = report.get("timestamp", "")
    components = report.get("components", {})

    print(f"=== Heartbeat Report ({timestamp}) ===")
    print(f"  Overall: {overall}")

    if components:
        print("  Components:")
        for name, info in components.items():
            if isinstance(info, dict):
                st = info.get("status", "?").upper()
                msg = info.get("message", "")
                latency = info.get("latency_ms", "")
                lat_str = f" ({latency}ms)" if latency else ""
                print(f"    {name}: {st}{lat_str}{' — ' + msg if msg else ''}")
            else:
                print(f"    {name}: {info}")

    missed = report.get("missed_heartbeats", [])
    if missed:
        print(f"  Missed heartbeats: {len(missed)}")
        for m in missed[:5]:
            print(f"    - {m}")

    errors = report.get("errors", [])
    if errors:
        print("  Errors:")
        for e in errors[:5]:
            print(f"    - {e}")
    print()


# ── Argument parser ────────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aiss",
        description=(
            "AISS Engineering Agent — autonomous engineering and QA layer.\n\n"
            "Environment variables:\n"
            "  AISS_HOST          API host (default: 127.0.0.1)\n"
            "  AISS_PORT          API port (default: 8180)\n"
            "  AISS_BEAT_INTERVAL Heartbeat interval in seconds (default: 30)\n"
            "  AISS_UDL_API_KEY   UDL API key\n"
            "  AISS_DB_PATH       Local SQLite database path\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--version", action="version", version="aiss 0.1.0")

    sub = parser.add_subparsers(dest="command", metavar="command")

    # scan
    sub.add_parser(
        "scan",
        help="Run a full source discovery scan and generate a health report",
    )

    # analyze
    analyze_p = sub.add_parser(
        "analyze",
        help="Analyze a log message or error through the intelligence pipeline",
    )
    analyze_p.add_argument(
        "text", nargs="?", default="",
        help="Log text, error message, or traceback to analyze",
    )
    analyze_p.add_argument(
        "--files", nargs="*", metavar="FILE",
        help="Related changed files",
    )

    # test
    sub.add_parser("test", help="Run all available test suites")

    # serve
    serve_p = sub.add_parser("serve", help="Start the FastAPI API server")
    serve_p.add_argument("--host", default="", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=0, help="Bind port (default: 8180)")

    # start
    start_p = sub.add_parser(
        "start",
        help="Start everything: initial scan + API server + file monitor",
    )
    start_p.add_argument("--host", default="", help="Bind host")
    start_p.add_argument("--port", type=int, default=0, help="Bind port")

    # beat
    beat_p = sub.add_parser(
        "beat",
        help="Start the heartbeat monitor (health checks + fault detection)",
    )
    beat_p.add_argument(
        "--interval", type=int, default=30,
        help="Heartbeat interval in seconds (default: 30)",
    )
    beat_p.add_argument(
        "--once", action="store_true",
        help="Run one heartbeat cycle and exit",
    )

    # heal
    heal_p = sub.add_parser(
        "heal",
        help="Run the autonomous repair pipeline on a log/error",
    )
    heal_p.add_argument(
        "text", nargs="?", default="",
        help="Log text or error to repair",
    )
    heal_p.add_argument(
        "--files", nargs="*", metavar="FILE",
        help="Changed files related to the error",
    )

    # database
    db_provision_p = sub.add_parser(
        "db-provision",
        help="Create or upgrade local SQLite schemas with backup-before-change",
    )
    db_provision_p.add_argument("--db-path", default="", help="Database file (default: AISS_DB_PATH)")
    db_status_p = sub.add_parser("db-status", help="Check database readiness and integrity")
    db_status_p.add_argument("--db-path", default="", help="Database file (default: AISS_DB_PATH)")

    # status
    sub.add_parser(
        "status",
        help="Show system status: active incidents, heartbeat, module health",
    )

    return parser


# ── Entry point ────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> None:
    """Main CLI entry point.  Called by the installed `aiss` script."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    _configure_logging(verbose=getattr(args, "verbose", False))

    _COMMANDS = {
        "scan":    cmd_scan,
        "analyze": cmd_analyze,
        "test":    cmd_test,
        "serve":   cmd_serve,
        "start":   cmd_start,
        "beat":    cmd_beat,
        "heal":    cmd_heal,
        "db-provision": cmd_db_provision,
        "db-status": cmd_db_status,
        "status":  cmd_status,
    }

    if not args.command:
        parser.print_help()
        sys.exit(1)

    handler = _COMMANDS.get(args.command)
    if not handler:
        print(f"[ERROR] Unknown command: {args.command}", file=sys.stderr)
        parser.print_help()
        sys.exit(1)

    sys.exit(handler(args))


if __name__ == "__main__":
    main()
