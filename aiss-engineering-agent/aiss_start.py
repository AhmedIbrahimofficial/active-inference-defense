"""AISS full-start helper.

Referenced by main.py for the `start` and `analyze` subcommands when
running directly as `python main.py start/analyze`.

For the installed `aiss` command, prefer `cli.py` which provides a
proper entry point.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)


def do_analyze(text: str, files: list[str] | None = None) -> None:
    """Analyze a log message or error through the intelligence pipeline."""
    from intelligence.pipeline import IntelligencePipeline

    files = files or []
    print(f"Analyzing: {text[:80] or '(empty)'}")
    if files:
        print(f"Files: {', '.join(files)}")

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

    print(f"\nStatus     : {status}")
    print(f"Confidence : {confidence:.2f}")
    print(f"Top finding: {top}")
    print(f"Evidence   : {len(evidence)} record(s)")

    for stage, err in result.get("stage_errors", {}).items():
        print(f"[warn] Stage {stage}: {err}")


def main() -> None:
    """Start everything: scan → serve + monitor."""
    from main import run_scan, serve
    from config import config
    from provisioning.provisioner import ensure_database_ready

    print("AISS starting (full mode)...")
    report = ensure_database_ready()
    print(f"[+] Database ready: {report.path} ({report.table_count} tables)")

    # Initial scan
    try:
        run_scan()
    except Exception as exc:
        print(f"[warn] Initial scan failed: {exc}")

    # Start monitor in background and feed its changes into the same twin service.
    monitor_started = False
    monitor = None
    monitor_thread = None
    try:
        from digital_twin.service import get_service
        from monitor import ContinuousMonitor
        twin_service = get_service()
        if twin_service.get_status().total_components == 0:
            twin_service.discover()
        monitor = ContinuousMonitor(on_changes=twin_service.patch)
        monitor.build_baseline()
        monitor_thread = threading.Thread(target=monitor.start, daemon=True, name="aiss-monitor")
        monitor_thread.start()
        monitor_started = monitor.wait_until_ready(timeout=15)
        if monitor_started:
            print("[+] File monitor and Digital Twin updates started")
        else:
            print(f"[warn] Monitor failed readiness check: {monitor.worker_error or 'timeout'}")
    except Exception as exc:
        print(f"[warn] Monitor failed to start: {exc}")

    # Start the API server (blocks); fall back to the twin watcher if needed.
    try:
        serve(
            config.api_host,
            config.api_port,
            start_twin_watcher=not monitor_started,
        )
    finally:
        if monitor is not None:
            monitor.stop()
        if monitor_thread is not None:
            monitor_thread.join(timeout=5)


if __name__ == "__main__":
    main()
