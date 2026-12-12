"""AISS Engineering Agent — Continuous Monitoring Process.

Uses watchfiles to detect file system changes in real time, then performs
incremental discovery, analysis, and test selection on only the affected files.

Features:
- SHA-256 baseline persistence (survives restart)
- Debounced event batching (multiple rapid changes are collected)
- Queued processing (changes during a running job are queued)
- Incremental re-scan (only changed files are re-parsed)
- Affected test selection (only tests relevant to the change run)
- Memory and timing metrics recorded per event
- SQLite-backed event log and baseline store

Usage:
    python -m monitor              # Start monitoring
    python -m monitor --once       # Run one scan cycle and exit
    python -m monitor --report     # Print monitoring event log
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import sqlite3
import sys
import threading
import time
import tracemalloc
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from config import config

# Ensure agent dir is on path
_AGENT_DIR = str(Path(__file__).resolve().parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)


# ── Enums ──────────────────────────────────────────────────────────────


class ChangeType(str, Enum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"


class JobStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNTESTED = "untested"


# ── Data classes ───────────────────────────────────────────────────────


@dataclass
class FileChange:
    """A detected file change."""

    path: str
    relative_path: str
    change_type: ChangeType
    old_hash: str
    new_hash: str
    language: str
    detected_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class MonitorEvent:
    """A monitoring event with full audit trail."""

    event_id: int
    timestamp: str
    event_type: str  # "change_detected", "incremental_scan", "test_selection", "test_run", "baseline_built"
    changed_files: list[FileChange] = field(default_factory=list)
    affected_tests: list[str] = field(default_factory=list)
    test_results: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    memory_kb: int = 0
    status: str = ""
    details: dict[str, Any] = field(default_factory=dict)


# ── Monitor SQLite schema ──────────────────────────────────────────────


def _init_monitor_db(db_path: Path) -> None:
    """Create monitor-specific tables in the engineering database."""
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS monitor_baseline (
            path TEXT PRIMARY KEY,
            relative_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            language TEXT NOT NULL,
            line_count INTEGER DEFAULT 0,
            last_scanned TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitor_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            changed_files TEXT,
            affected_tests TEXT,
            test_results TEXT,
            duration_ms INTEGER DEFAULT 0,
            memory_kb INTEGER DEFAULT 0,
            status TEXT DEFAULT '',
            details TEXT
        );

        CREATE TABLE IF NOT EXISTS monitor_pending (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            path TEXT NOT NULL,
            change_type TEXT NOT NULL,
            processed INTEGER DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_monitor_events_ts
            ON monitor_events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_monitor_pending
            ON monitor_pending(processed);
        """
    )
    conn.commit()
    conn.close()


# ── Continuous Monitor ─────────────────────────────────────────────────


class ContinuousMonitor:
    """Continuous file monitoring with incremental analysis."""

    DEBOUNCE_MS = 500  # Collect changes for 500ms before processing
    WATCH_DEBOUNCE = 500  # watchfiles debounce parameter (ms)

    def __init__(
        self,
        db_path: Path | None = None,
        skip_test_execution: bool = False,
        on_changes: Callable[[list[tuple[str, str]]], None] | None = None,
    ) -> None:
        self.cfg = config
        self.db_path = db_path or self.cfg.db_path
        self.skip_test_execution = skip_test_execution
        self._on_changes = on_changes
        self._conn: sqlite3.Connection | None = None
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._failed_event = threading.Event()
        self._worker_error = ""
        self._event_queue: queue.Queue[list[tuple[int, str]]] = queue.Queue()
        self._watcher_error: str = ""
        self._is_processing = False
        self._processing_lock = threading.Lock()
        self.baseline: dict[str, dict[str, Any]] = {}
        _init_monitor_db(self.db_path)

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ── Baseline management ──────────────────────────────────────────

    def _compute_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
        except (OSError, PermissionError):
            return ""
        return h.hexdigest()

    def _count_lines(self, path: Path) -> int:
        try:
            with open(path, "rb") as f:
                return sum(1 for _ in f)
        except (OSError, PermissionError):
            return 0

    def build_baseline(self) -> int:
        """Build or load the file baseline from SQLite.

        Returns the number of files in the baseline.
        """
        # Try loading from SQLite first
        rows = self.conn.execute("SELECT * FROM monitor_baseline").fetchall()
        if rows:
            for row in rows:
                self.baseline[row["path"]] = {
                    "sha256": row["sha256"],
                    "relative_path": row["relative_path"],
                    "language": row["language"],
                    "line_count": row["line_count"],
                }
            self._record_event("baseline_loaded", {"file_count": len(self.baseline)})
            return len(self.baseline)

        # Build from scan
        return self._scan_baseline()

    def _scan_baseline(self) -> int:
        """Scan all source files and store their hashes.

        Scans both the main project (excluding ignored dirs) AND the
        engineering agent's own source files (which are normally excluded
        by the ignore_dirs filter but need to be monitored for changes).
        """
        import os as _os
        scan_root = self.cfg.project_root
        count = 0
        now_iso = datetime.now(UTC).isoformat()
        ignore_names = set(self.cfg.ignore_dirs)
        ext_map = self.cfg.source_extensions

        def _hash_file(p: Path) -> tuple[str, int] | None:
            sha = self._compute_sha256(p)
            if not sha:
                return None
            return (sha, self._count_lines(p))

        # Scan the main project with directory pruning (never enters ignored dirs)
        def _scan_project_dir(directory: Path) -> None:
            nonlocal count
            try:
                with _os.scandir(directory) as it:
                    for entry in it:
                        if entry.name in ignore_names:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_project_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            ext = Path(entry.name).suffix.lower()
                            if ext not in ext_map:
                                continue
                            full_path = Path(entry.path)
                            try:
                                if entry.stat().st_size == 0:
                                    continue
                            except OSError:
                                continue
                            result = _hash_file(full_path)
                            if not result:
                                continue
                            sha, lines = result
                            try:
                                relative = str(full_path.relative_to(scan_root)).replace("\\", "/")
                            except ValueError:
                                relative = str(full_path).replace("\\", "/")
                            language = ext_map[ext]
                            path_str = str(full_path)
                            self.baseline[path_str] = {
                                "sha256": sha,
                                "relative_path": relative,
                                "language": language,
                                "line_count": lines,
                            }
                            self.conn.execute(
                                "INSERT OR REPLACE INTO monitor_baseline (path, relative_path, sha256, language, line_count, last_scanned) VALUES (?, ?, ?, ?, ?, ?)",
                                (path_str, relative, sha, language, lines, now_iso),
                            )
                            count += 1
            except (OSError, PermissionError):
                pass

        _scan_project_dir(scan_root)

        # Also scan the engineering agent's own source files with directory pruning
        agent_dir = self.cfg.agent_dir
        agent_skip_dirs = {"__pycache__", ".pytest_cache", ".ruff_cache", ".coverage_tmp", "tests"}

        def _scan_agent_dir(directory: Path) -> None:
            nonlocal count
            try:
                with _os.scandir(directory) as it:
                    for entry in it:
                        name = entry.name
                        if name in agent_skip_dirs:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_agent_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            ext = Path(name).suffix.lower()
                            if ext not in ext_map:
                                continue
                            full_path = Path(entry.path)
                            try:
                                if entry.stat().st_size == 0:
                                    continue
                            except OSError:
                                continue
                            result = _hash_file(full_path)
                            if not result:
                                continue
                            sha, lines = result
                            try:
                                relative = str(full_path.relative_to(scan_root)).replace("\\", "/")
                            except ValueError:
                                relative = str(full_path).replace("\\", "/")
                            language = ext_map[ext]
                            path_str = str(full_path)
                            if path_str not in self.baseline:
                                self.baseline[path_str] = {
                                    "sha256": sha,
                                    "relative_path": relative,
                                    "language": language,
                                    "line_count": lines,
                                }
                                self.conn.execute(
                                    "INSERT OR REPLACE INTO monitor_baseline (path, relative_path, sha256, language, line_count, last_scanned) VALUES (?, ?, ?, ?, ?, ?)",
                                    (path_str, relative, sha, language, lines, now_iso),
                                )
                                count += 1
            except (OSError, PermissionError):
                pass

        _scan_agent_dir(agent_dir)

        self.conn.commit()
        self._record_event("baseline_built", {"file_count": count})
        return count

    def _update_baseline_file(self, path: str, sha: str, lines: int) -> None:
        """Update a single file in the baseline."""
        p = Path(path)
        try:
            relative = str(p.relative_to(self.cfg.project_root)).replace("\\", "/")
        except ValueError:
            relative = str(p).replace("\\", "/")

        ext = p.suffix.lower()
        language = self.cfg.source_extensions.get(ext, "unknown")

        self.baseline[path] = {
            "sha256": sha,
            "relative_path": relative,
            "language": language,
            "line_count": lines,
        }

        now_iso = datetime.now(UTC).isoformat()
        self.conn.execute(
            "INSERT OR REPLACE INTO monitor_baseline (path, relative_path, sha256, language, line_count, last_scanned) VALUES (?, ?, ?, ?, ?, ?)",
            (path, relative, sha, language, lines, now_iso),
        )
        self.conn.commit()

    # ── Event recording ────────────────────────────────────────────────

    def _record_event(
        self,
        event_type: str,
        data: dict[str, Any],
        duration_ms: int = 0,
        memory_kb: int = 0,
        status: str = "",
    ) -> int:
        """Record a monitoring event to SQLite."""
        now_iso = datetime.now(UTC).isoformat()
        cur = self.conn.execute(
            """INSERT INTO monitor_events
               (timestamp, event_type, changed_files, affected_tests, test_results, duration_ms, memory_kb, status, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                now_iso,
                event_type,
                json.dumps(data.get("changed_files", []), default=str),
                json.dumps(data.get("affected_tests", []), default=str),
                json.dumps(data.get("test_results", {}), default=str),
                duration_ms,
                memory_kb,
                status,
                json.dumps(data, default=str),
            ),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Get recent monitoring events."""
        rows = self.conn.execute(
            "SELECT * FROM monitor_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        results = []
        for r in rows:
            entry = dict(r)
            entry["details"] = json.loads(entry.get("details") or "{}")
            entry["changed_files"] = json.loads(entry.get("changed_files") or "[]")
            entry["affected_tests"] = json.loads(entry.get("affected_tests") or "[]")
            entry["test_results"] = json.loads(entry.get("test_results") or "{}")
            results.append(entry)
        return results

    # ── Affected test selection ────────────────────────────────────────

    # Map of source module → test file in engineering agent
    AGENT_TEST_MAP: dict[str, str] = {
        "discovery/source_scanner.py": "tests/test_discovery.py",
        "discovery/feature_discovery.py": "tests/test_discovery.py",
        "discovery/dependency_analyzer.py": "tests/test_discovery.py",
        "discovery/route_discovery.py": "tests/test_discovery.py",
        "discovery/coverage_analyzer.py": "tests/test_reporting.py",
        "registry/models.py": "tests/test_registry.py",
        "registry/feature_registry.py": "tests/test_registry.py",
        "reporting/health_reporter.py": "tests/test_reporting.py",
        "testing/test_orchestrator.py": "tests/test_orchestrator.py",
        "testing/api_test_runner.py": "tests/test_api_browser.py",
        "testing/browser_test_runner.py": "tests/test_api_browser.py",
        "testing/unit_test_runner.py": "tests/test_orchestrator.py",
        "testing/integration_test_runner.py": "tests/test_orchestrator.py",
        "memory/engineering_memory.py": "tests/test_reporting.py",
        "config.py": "tests/test_registry.py",
        "main.py": None,
        "api/routes.py": None,
    }

    def _select_affected_tests(self, changed_files: list[FileChange]) -> list[str]:
        """Determine which test files are affected by the changes.

        Uses:
        - Direct mapping for engineering agent source files
        - Same-directory heuristic for AISS app files
        - Import graph would be ideal but this is faster for incremental
        """
        affected: set[str] = set()

        for change in changed_files:
            rel = change.relative_path

            # Check if it's an engineering agent file (not in ignore_dirs because
            # we're looking at files outside the agent dir)
            # Agent files are under aiss-engineering-agent/
            if "aiss-engineering-agent" in rel:
                # Extract the module path relative to agent dir
                parts = rel.split("aiss-engineering-agent/")
                if len(parts) > 1:
                    module_path = parts[1]
                    # If it IS a test file, it's affected by itself
                    if module_path.startswith("tests/test_"):
                        affected.add(module_path)
                        continue

                    # Look up in the direct map
                    mapped = self.AGENT_TEST_MAP.get(module_path)
                    if mapped:
                        affected.add(mapped)
                    else:
                        # Try partial match: any test file containing the module name
                        module_stem = Path(module_path).stem
                        for test_file, test_path in self.AGENT_TEST_MAP.items():
                            if test_path and module_stem in test_path:
                                affected.add(test_path)

            # For AISS app files (JS/TS/TSX)
            elif change.language in ("javascript", "typescript", "tsx"):
                # Check for test files in the same directory
                changed_dir = str(Path(rel).parent)
                changed_stem = Path(rel).stem

                for path_str, info in self.baseline.items():
                    bl_rel = info["relative_path"]
                    bl_name = Path(bl_rel).name
                    # Check if it's a test file matching the changed file
                    if any(bl_name.startswith(pat.replace("*", "")) for pat in
                           ["test_", "app-routing.test", "app-routing.spec"]):
                        if changed_dir == str(Path(bl_rel).parent):
                            affected.add(bl_rel)

                # Also check if the changed file IS a test file
                bl_name = Path(rel).name
                if any(pat.replace("*", "") in bl_name for pat in ["test_", ".test.", ".spec."]):
                    affected.add(rel)

        return sorted(affected)

    # ── Incremental processing ─────────────────────────────────────────

    def _process_changes(self, raw_changes: list[tuple[int, str]]) -> MonitorEvent | None:
        """Process a batch of file changes.

        Returns a MonitorEvent with full details, or None if no real changes.
        """
        from watchfiles import Change

        tracemalloc.start()
        start_time = time.time()

        # Deduplicate and filter
        # Note: We do NOT filter by is_ignored here because:
        # 1. The watcher thread already filters
        # 2. When called directly (e.g., from acceptance tests), the caller
        #    has already decided which files to process
        # 3. We need to detect changes to the engineering agent's own files
        unique_paths: dict[str, int] = {}
        for change_int, path_str in raw_changes:
            p = Path(path_str)
            ext = p.suffix.lower()
            if ext not in self.cfg.source_extensions:
                continue
            # Keep the latest change type for each path
            unique_paths[str(p.resolve())] = change_int

        if not unique_paths:
            return None

        # Build FileChange objects with hash comparison
        changes: list[FileChange] = []
        for path_str, change_int in unique_paths.items():
            p = Path(path_str)
            old_hash = self.baseline.get(path_str, {}).get("sha256", "")

            if change_int == Change.deleted:
                # File deleted
                new_hash = ""
                change_type = ChangeType.DELETED
                lines = 0
                ext_lang = self.baseline.get(path_str, {}).get("language", "unknown")
            else:
                new_hash = self._compute_sha256(p)
                lines = self._count_lines(p)
                if old_hash == "":
                    change_type = ChangeType.ADDED
                elif old_hash != new_hash:
                    change_type = ChangeType.MODIFIED
                else:
                    # Hash unchanged — no real change (e.g., touch without modification)
                    continue

                ext = p.suffix.lower()
                ext_lang = self.cfg.source_extensions.get(ext, "unknown")

            try:
                relative = str(p.relative_to(self.cfg.project_root)).replace("\\", "/")
            except ValueError:
                relative = str(p).replace("\\", "/")

            changes.append(FileChange(
                path=path_str,
                relative_path=relative,
                change_type=change_type,
                old_hash=old_hash[:16] + "..." if len(old_hash) > 16 else old_hash,
                new_hash=new_hash[:16] + "..." if len(new_hash) > 16 else new_hash,
                language=ext_lang,
            ))

            # Update baseline
            if change_type != ChangeType.DELETED:
                self._update_baseline_file(path_str, new_hash, lines)
            else:
                self.baseline.pop(path_str, None)
                self.conn.execute("DELETE FROM monitor_baseline WHERE path = ?", (path_str,))
                self.conn.commit()

        if not changes:
            return None

        if self._on_changes:
            try:
                self._on_changes([
                    (change.path, change.change_type.value)
                    for change in changes
                ])
            except Exception as exc:
                self._watcher_error = f"Digital Twin callback failed: {exc}"

        # Record the change detection
        self._record_event("change_detected", {
            "changed_files": [
                {"path": c.relative_path, "type": c.change_type.value, "old_hash": c.old_hash, "new_hash": c.new_hash}
                for c in changes
            ],
        })

        # Select affected tests
        affected_tests = self._select_affected_tests(changes)
        self._record_event("test_selection", {
            "changed_files": [c.relative_path for c in changes],
            "affected_tests": affected_tests,
        })

        # Run affected tests
        test_results: dict[str, Any] = {}
        test_status = JobStatus.UNTESTED

        if self.skip_test_execution:
            test_status = JobStatus.SKIPPED
            test_results = {"reason": "Test execution skipped (acceptance test mode)"}
        elif affected_tests:
            test_status, test_results = self._run_affected_tests(affected_tests)
        else:
            test_status = JobStatus.SKIPPED
            test_results = {"reason": "No affected tests found for changed files"}

        # Record incremental scan event
        duration_ms = int((time.time() - start_time) * 1000)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        memory_kb = peak // 1024

        # ── Intelligence feedback loop ─────────────────────────────────
        # Feed the change + test results back into IntelligenceCore so
        # the reasoning layer can learn from each incremental cycle.
        intelligence_result: dict[str, Any] = {}
        if not self.skip_test_execution:
            intelligence_result = self._run_intelligence_feedback(changes, test_results)

        event_id = self._record_event(
            "incremental_scan",
            {
                "changed_files": [
                    {"path": c.relative_path, "type": c.change_type.value, "language": c.language}
                    for c in changes
                ],
                "affected_tests": affected_tests,
                "test_results": test_results,
                "intelligence": intelligence_result,
            },
            duration_ms=duration_ms,
            memory_kb=memory_kb,
            status=test_status.value,
        )

        return MonitorEvent(
            event_id=event_id,
            timestamp=datetime.now(UTC).isoformat(),
            event_type="incremental_scan",
            changed_files=changes,
            affected_tests=affected_tests,
            test_results=test_results,
            duration_ms=duration_ms,
            memory_kb=memory_kb,
            status=test_status.value,
        )

    def _run_intelligence_feedback(
        self,
        changes: list[FileChange],
        test_results: dict[str, Any],
    ) -> dict[str, Any]:
        """Feed incremental change + test results into the intelligence pipeline.

        Runs diagnosis (Parts 2–7) always, and triggers autonomous repair
        (Module 9 full pipeline) when test failures are detected. Never blocks
        the monitor loop — all repair errors are caught and logged.
        """
        try:
            from intelligence.pipeline import IntelligencePipeline

            # Build log text from test failures
            log_parts: list[str] = []
            has_failures = False
            for tf in test_results.get("test_files", []):
                if isinstance(tf, dict) and tf.get("status") == "failed":
                    has_failures = True
                    name = tf.get("file", "")
                    out  = tf.get("output_preview", "")
                    if name:
                        log_parts.append(f"FAILED {name}")
                    if out:
                        log_parts.append(out[:800])
            stdout = test_results.get("stdout", "") or test_results.get("output", "")
            if stdout:
                log_parts.append(stdout[:1000])

            log_text = "\n".join(log_parts)
            changed_file_paths = [c.relative_path for c in changes]

            # Run intelligence pipeline for diagnosis (always)
            pipeline = IntelligencePipeline()
            result = pipeline.run(
                log_text=log_text,
                changed_files=changed_file_paths,
                test_results=test_results,
            )

            # If test failures detected, trigger autonomous repair pipeline
            repair_result: dict[str, Any] = {}
            if has_failures:
                try:
                    from orchestrator import EngineeringOrchestrator
                    orch = EngineeringOrchestrator()
                    repair_result = orch.run_full_pipeline(
                        log_text=log_text,
                        changed_files=changed_file_paths,
                        test_results=test_results,
                        source="monitor_auto",
                    )
                    orch.close()
                except Exception as exc:
                    repair_result = {"status": "error", "error": str(exc)}

            # Return a compact summary suitable for the dashboard
            return {
                "status":       result.get("status"),
                "root_cause":   result.get("root_cause", {}),
                "decision":     result.get("decision", {}),
                "evidence":     result.get("evidence", [])[:10],
                "stage_status": result.get("stage_status", {}),
                "stage_errors": result.get("stage_errors", {}),
                "duration_ms":  result.get("duration_ms", 0),
                "repair":       repair_result,
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    def _run_affected_tests(self, affected_tests: list[str]) -> tuple[JobStatus, dict[str, Any]]:
        """Run the affected test files using pytest with xdist."""
        import subprocess

        results: dict[str, Any] = {"test_files": [], "passed": 0, "failed": 0, "skipped": 0}
        overall_passed = True
        any_executed = False

        for test_rel in affected_tests:
            if test_rel.startswith("tests/"):
                test_path = self.cfg.agent_dir / test_rel
            else:
                test_path = self.cfg.project_root / test_rel

            if not test_path.exists():
                results["test_files"].append({
                    "file": test_rel, "status": "skipped", "reason": "File not found"
                })
                results["skipped"] += 1
                continue

            cmd = [
                sys.executable, "-m", "pytest",
                str(test_path),
                "--tb=short", "--no-header", "-q", "-x",
                "-p", "no:cacheprovider",
                "--override-ini=addopts=",
            ]

            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=90,
                )
                any_executed = True
                output = proc.stdout + proc.stderr
                passed_count = output.count(" PASSED") + output.count(" passed")
                failed_count = output.count(" FAILED") + output.count(" failed")
                skipped_count = output.count(" SKIPPED") + output.count(" skipped")

                results["test_files"].append({
                    "file": test_rel,
                    "status": "passed" if proc.returncode == 0 else "failed",
                    "passed": passed_count, "failed": failed_count,
                    "skipped": skipped_count, "exit_code": proc.returncode,
                    "output_preview": output[-300:],
                })
                results["passed"] += passed_count
                results["failed"] += failed_count
                results["skipped"] += skipped_count
                if proc.returncode != 0:
                    overall_passed = False

            except subprocess.TimeoutExpired:
                results["test_files"].append({
                    "file": test_rel, "status": "failed", "reason": "Timeout (90s)"
                })
                results["failed"] += 1
                overall_passed = False
            except Exception as e:
                results["test_files"].append({
                    "file": test_rel, "status": "failed", "reason": str(e)
                })
                results["failed"] += 1
                overall_passed = False

        if not any_executed:
            return JobStatus.SKIPPED, results
        return (JobStatus.PASSED if overall_passed else JobStatus.FAILED), results

    # ── Watcher thread ─────────────────────────────────────────────────

    def _watch_loop(self) -> None:
        """Background thread that watches for file changes using watchfiles.

        This thread must NOT access SQLite directly — it only puts events
        in the queue for the main thread to process.
        """
        try:
            from watchfiles import watch
        except ImportError:
            self._watcher_error = "watchfiles not installed"
            return

        try:
            for changes in watch(
                self.cfg.project_root,
                debounce=self.WATCH_DEBOUNCE,
                rust_timeout=1000,
                yield_on_timeout=True,
            ):
                if self._stop_event.is_set():
                    break

                # Filter and queue
                filtered = []
                for change, path_str in changes:
                    p = Path(path_str)
                    ext = p.suffix.lower()
                    if ext not in self.cfg.source_extensions:
                        continue
                    # Allow both project files (non-ignored) and agent files
                    is_agent_file = str(p).startswith(str(self.cfg.agent_dir))
                    if not is_agent_file and self.cfg.is_ignored(p):
                        continue
                    # Skip test files and cache dirs in agent
                    if is_agent_file:
                        parts = p.parts
                        if any(s in parts for s in ("__pycache__", ".pytest_cache", "tests")):
                            continue
                    filtered.append((int(change), path_str))

                if filtered:
                    self._event_queue.put(filtered)
        except Exception as e:
            self._watcher_error = str(e)

    # ── Main loop ─────────────────────────────────────────────────────

    @property
    def healthy(self) -> bool:
        return (
            self._ready_event.is_set()
            and not self._failed_event.is_set()
            and not self._stop_event.is_set()
            and not self._watcher_error
        )

    @property
    def worker_error(self) -> str:
        return self._worker_error or self._watcher_error

    def wait_until_ready(self, timeout: float = 15.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._ready_event.wait(timeout=0.1):
                return self.healthy
            if self._failed_event.is_set():
                return False
        return False

    def start(self) -> None:
        """Run the monitor and publish a truthful worker readiness result."""
        try:
            self._run()
        except Exception as exc:
            self._worker_error = str(exc)
            self._failed_event.set()
            self._record_event("monitor_error", {"error": self._worker_error})
            print(f"Monitor worker failed: {self._worker_error}")
        finally:
            self.close()

    def _run(self) -> None:
        """Start the continuous monitoring process."""
        print("=" * 60)
        print("AISS Engineering Agent — Continuous Monitor")
        print(f"Project root: {self.cfg.project_root}")
        print(f"Database: {self.db_path}")
        print("=" * 60)

        # Build or load baseline
        baseline_count = self.build_baseline()
        print(f"\nBaseline: {baseline_count} files loaded")

        # Check for pending events from previous run
        pending = self.conn.execute(
            "SELECT * FROM monitor_pending WHERE processed = 0 ORDER BY id"
        ).fetchall()
        if pending:
            print(f"\nFound {len(pending)} pending event(s) from previous run")
            # Process pending events
            raw_changes = []
            for p in pending:
                raw_changes.append((0, p["path"]))  # 0 = Change.modified
                self.conn.execute("UPDATE monitor_pending SET processed = 1 WHERE id = ?", (p["id"],))
            self.conn.commit()
            result = self._process_changes(raw_changes)
            if result:
                print(f"  Processed pending: {len(result.changed_files)} file(s), status={result.status}")
        else:
            print("\nNo pending events from previous run")

        # Start watcher thread
        print("\nStarting file watcher...")
        watcher_thread = threading.Thread(target=self._watch_loop, daemon=True)
        watcher_thread.start()
        time.sleep(2)
        if self._watcher_error:
            print(f"  WATCHER ERROR: {self._watcher_error}")
            self._record_event("watcher_error", {"error": self._watcher_error})
            self._worker_error = self._watcher_error
            self._failed_event.set()
            return
        self._ready_event.set()
        print(f"Watching: {self.cfg.project_root}")
        print(f"Debounce: {self.WATCH_DEBOUNCE}ms")
        print(f"Workers: 2 (pytest-xdist)")
        print("\nMonitoring started. Press Ctrl+C to stop.\n")

        # Main processing loop
        event_count = 0
        try:
            while not self._stop_event.is_set():
                # Check for events
                try:
                    first_batch = self._event_queue.get(timeout=1)
                except queue.Empty:
                    continue

                # Collect more events within debounce window
                all_changes = list(first_batch)
                deadline = time.time() + (self.DEBOUNCE_MS / 1000)
                while time.time() < deadline:
                    try:
                        batch = self._event_queue.get(timeout=0.05)
                        all_changes.extend(batch)
                    except queue.Empty:
                        pass

                # Check if we're already processing
                with self._processing_lock:
                    if self._is_processing:
                        # Queue for later
                        for change_int, path_str in all_changes:
                            self.conn.execute(
                                "INSERT INTO monitor_pending (timestamp, path, change_type, processed) VALUES (?, ?, ?, 0)",
                                (datetime.now(UTC).isoformat(), path_str, str(change_int)),
                            )
                        self.conn.commit()
                        print(f"  [QUEUED] {len(all_changes)} change(s) queued (processing in progress)")
                        continue
                    self._is_processing = True

                # Process changes
                try:
                    result = self._process_changes(all_changes)
                    if result:
                        event_count += 1
                        print(f"\n[EVENT #{event_count}] {result.timestamp}")
                        for c in result.changed_files:
                            print(f"  Changed: {c.relative_path} ({c.change_type.value})")
                            print(f"    Old hash: {c.old_hash}")
                            print(f"    New hash: {c.new_hash}")
                            print(f"    Language: {c.language}")
                        if result.affected_tests:
                            print(f"  Affected tests: {', '.join(result.affected_tests)}")
                            for tf in result.test_results.get("test_files", []):
                                status_icon = "PASS" if tf["status"] == "passed" else "FAIL"
                                print(f"    [{status_icon}] {tf['file']} "
                                      f"({tf.get('passed', 0)} passed, {tf.get('failed', 0)} failed)")
                        else:
                            print(f"  Affected tests: none (skipped)")
                        print(f"  Duration: {result.duration_ms}ms")
                        print(f"  Memory:   {result.memory_kb}KB")
                        print(f"  Status:   {result.status}")
                    else:
                        print(f"  [NO CHANGE] {len(all_changes)} raw event(s) — no hash differences detected")
                finally:
                    with self._processing_lock:
                        self._is_processing = False
                        # Check for queued events
                        pending = self.conn.execute(
                            "SELECT * FROM monitor_pending WHERE processed = 0 ORDER BY id"
                        ).fetchall()
                        if pending:
                            # Re-queue them
                            raw = []
                            for p in pending:
                                raw.append((0, p["path"]))
                                self.conn.execute("UPDATE monitor_pending SET processed = 1 WHERE id = ?", (p["id"],))
                            self.conn.commit()
                            self._event_queue.put(raw)
                            print(f"  [REQUEUED] {len(raw)} pending change(s)")

        except KeyboardInterrupt:
            print("\n\nStopping monitor...")

        # Save state
        self._record_event("monitor_stopped", {"total_events": event_count})
        print(f"\nMonitor stopped. Processed {event_count} event(s).")
        print(f"Baseline persists {len(self.baseline)} files in database.")
        self.close()

    def stop(self) -> None:
        """Signal the monitor to stop."""
        self._stop_event.set()

    def print_report(self) -> None:
        """Print the monitoring event log."""
        events = self.get_events(limit=100)
        print("=" * 60)
        print("AISS Continuous Monitor — Event Log")
        print("=" * 60)
        for e in events:
            print(f"\n[{e['id']}] {e['timestamp']} — {e['event_type']}")
            print(f"  Status:   {e['status']}")
            print(f"  Duration: {e['duration_ms']}ms")
            print(f"  Memory:   {e['memory_kb']}KB")
            if e["changed_files"]:
                for cf in e["changed_files"]:
                    if isinstance(cf, dict):
                        print(f"  Changed:  {cf.get('path', '?')} ({cf.get('type', '?')})")
            if e["affected_tests"]:
                print(f"  Tests:    {', '.join(e['affected_tests'])}")
            details = e.get("details", {})
            if isinstance(details, dict):
                for k, v in details.items():
                    if k not in ("changed_files", "affected_tests", "test_results"):
                        print(f"  {k}: {v}")
        print("\n" + "=" * 60)


# ── CLI ─────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AISS Engineering Agent — Continuous Monitor"
    )
    subparsers = parser.add_subparsers(dest="command")

    start_parser = subparsers.add_parser("start", help="Start continuous monitoring")
    start_parser.add_argument("--db", type=str, default=None, help="Database path override")

    subparsers.add_parser("report", help="Print monitoring event log")
    subparsers.add_parser("baseline", help="Rebuild the file baseline")

    args = parser.parse_args()

    db_path = None
    if hasattr(args, "db") and args.db:
        db_path = Path(args.db)

    monitor = ContinuousMonitor(db_path=db_path)

    if args.command == "report":
        monitor.print_report()
        monitor.close()
    elif args.command == "baseline":
        # Clear existing baseline
        monitor.conn.execute("DELETE FROM monitor_baseline")
        monitor.conn.commit()
        count = monitor._scan_baseline()
        print(f"Baseline rebuilt: {count} files")
        monitor.close()
    else:
        monitor.start()


if __name__ == "__main__":
    main()
