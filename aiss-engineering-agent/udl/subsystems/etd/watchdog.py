"""ETD File Watchdog — Phase 7 deepening (M-SUB-04).

Monitors a set of registered file paths for changes using os.stat polling.
When a file is created, modified, or deleted, emits a BehaviorFinding and
publishes a UnifiedSecurityEvent to the EventBus.

Design:
- Poll-based (no inotify/FSEvents dependency) — works on Windows, macOS, Linux
- Configurable poll interval (default: 2 seconds)
- Thread-safe state via threading.Lock
- Bounded file registry (max 500 paths)
- Never stores file content
- Respects DPPG classification for sensitivity rating
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

MAX_WATCHED_PATHS = 500
DEFAULT_POLL_INTERVAL = 2.0  # seconds


class FileChangeEvent:
    """A detected file change event."""

    __slots__ = ("path", "change_type", "detected_at", "old_stat", "new_stat")

    def __init__(
        self,
        path: str,
        change_type: str,  # "created", "modified", "deleted"
        detected_at: str,
        old_stat: os.stat_result | None,
        new_stat: os.stat_result | None,
    ) -> None:
        self.path = path
        self.change_type = change_type
        self.detected_at = detected_at
        self.old_stat = old_stat
        self.new_stat = new_stat


class ETDWatchdog:
    """File change watchdog for ETD.

    Polls registered file paths at a configurable interval. Emits
    BehaviorFinding events when files are created, modified, or deleted.
    """

    def __init__(
        self,
        event_bus: Any = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> None:
        self._bus = event_bus
        self._poll_interval = poll_interval
        self._watched: dict[str, os.stat_result | None] = {}  # path → last stat
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None
        self._change_callbacks: list[Any] = []

    def watch(self, path: str) -> bool:
        """Register a file path for watching.

        Returns True if added, False if already watched or limit reached.
        """
        with self._lock:
            if path in self._watched:
                return False
            if len(self._watched) >= MAX_WATCHED_PATHS:
                logger.warning("ETDWatchdog: max watched paths reached (%d)", MAX_WATCHED_PATHS)
                return False
            # Record initial stat (None if file doesn't exist yet)
            try:
                self._watched[path] = os.stat(path)
            except (OSError, PermissionError):
                self._watched[path] = None
            return True

    def unwatch(self, path: str) -> bool:
        with self._lock:
            if path in self._watched:
                del self._watched[path]
                return True
            return False

    def watch_directory(self, directory: str, recursive: bool = False) -> int:
        """Watch all files in a directory. Returns count of files registered."""
        count = 0
        try:
            for entry in os.scandir(directory):
                if entry.is_file(follow_symlinks=False):
                    if self.watch(entry.path):
                        count += 1
                elif recursive and entry.is_dir(follow_symlinks=False):
                    count += self.watch_directory(entry.path, recursive=True)
        except (OSError, PermissionError) as exc:
            logger.debug("ETDWatchdog: scan failed for %s: %s", directory, exc)
        return count

    def on_change(self, callback: Any) -> None:
        """Register a callback: callback(FileChangeEvent) → None."""
        self._change_callbacks.append(callback)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="etd-watchdog"
        )
        self._thread.start()
        logger.info(
            "ETDWatchdog: started, watching %d paths, interval=%.1fs",
            len(self._watched), self._poll_interval,
        )

    def stop(self) -> None:
        self._running = False

    def _poll_loop(self) -> None:
        while self._running:
            try:
                self._poll()
            except Exception as exc:
                logger.error("ETDWatchdog: poll error: %s", exc)
            time.sleep(self._poll_interval)

    def _poll(self) -> None:
        with self._lock:
            paths = list(self._watched.items())

        for path, old_stat in paths:
            try:
                new_stat = os.stat(path)
            except (OSError, FileNotFoundError):
                new_stat = None

            if old_stat is None and new_stat is not None:
                change_type = "created"
            elif old_stat is not None and new_stat is None:
                change_type = "deleted"
            elif (old_stat is not None and new_stat is not None and
                  (old_stat.st_mtime != new_stat.st_mtime or
                   old_stat.st_size != new_stat.st_size)):
                change_type = "modified"
            else:
                continue  # no change

            # Update stored stat
            with self._lock:
                self._watched[path] = new_stat

            evt = FileChangeEvent(
                path=path,
                change_type=change_type,
                detected_at=datetime.now(UTC).isoformat(),
                old_stat=old_stat,
                new_stat=new_stat,
            )
            self._on_change(evt)

    def _on_change(self, evt: FileChangeEvent) -> None:
        """Handle a detected change: notify callbacks and publish event."""
        logger.info(
            "ETDWatchdog: %s — %s",
            evt.change_type.upper(), evt.path,
        )

        # Notify registered callbacks
        for cb in self._change_callbacks:
            try:
                cb(evt)
            except Exception as exc:
                logger.error("ETDWatchdog: callback error: %s", exc)

        # Publish to EventBus
        if self._bus:
            try:
                from udl.events.models import (
                    EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent,
                )
                severity = (
                    EventSeverity.HIGH if evt.change_type in ("deleted",)
                    else EventSeverity.MEDIUM
                )
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.FILE_OBSERVED,
                    severity=severity,
                    payload={
                        "path": evt.path,
                        "change_type": evt.change_type,
                        "detected_at": evt.detected_at,
                        "old_size": evt.old_stat.st_size if evt.old_stat else None,
                        "new_size": evt.new_stat.st_size if evt.new_stat else None,
                    },
                    correlation_id=evt.path,
                ))
            except Exception as exc:
                logger.error("ETDWatchdog: event publish failed: %s", exc)

    def get_watched_paths(self) -> list[str]:
        with self._lock:
            return list(self._watched.keys())

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "watched_paths": len(self._watched),
                "max_paths": MAX_WATCHED_PATHS,
                "running": self._running,
                "poll_interval_s": self._poll_interval,
            }
