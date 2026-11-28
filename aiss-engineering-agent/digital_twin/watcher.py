"""Live filesystem watcher for the Digital Twin.

A producer thread reconnects watchfiles after errors while a separate consumer
coalesces events and applies incremental graph patches. Ignored directories and
unsafe paths are filtered before they can mutate graph state.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from digital_twin.config import TwinConfig, is_excluded_path, resolve_safe_path

logger = logging.getLogger(__name__)

RETRY_DELAY_S = 10.0
MAX_BATCH = 200
_CHANGE_TYPES = {1: "added", 2: "modified", 3: "deleted"}


class TwinWatcher:
    """Feed coalesced filesystem changes into a DigitalTwinService."""

    def __init__(
        self,
        service: Any,
        watch_paths: list[Path] | None = None,
        on_patch: Callable[[list[Any]], None] | None = None,
        config: TwinConfig | None = None,
    ) -> None:
        self._service = service
        self._config = config or getattr(service, "_config", None) or TwinConfig()
        self._watch_paths = (
            [Path(path) for path in watch_paths]
            if watch_paths is not None
            else [self._config.project_root.resolve()]
        )
        self._on_patch = on_patch
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._consumer_thread: threading.Thread | None = None
        self._monitoring_active = False
        self._monitoring_error: str | None = None
        self._last_event_at: datetime | None = None
        self._total_patches = 0
        self._queue: queue.Queue[list[tuple[int, str]]] = queue.Queue()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._monitoring_error = None
        self._consumer_thread = threading.Thread(
            target=self._consume_loop,
            daemon=True,
            name="twin-watcher-consumer",
        )
        self._consumer_thread.start()
        self._thread = threading.Thread(
            target=self._run,
            daemon=True,
            name="twin-watcher",
        )
        self._thread.start()
        logger.info("TwinWatcher: started watching %s", self._watch_paths)

    def stop(self) -> None:
        self._stop_event.set()
        self._queue.put([])
        for thread in (self._thread, self._consumer_thread):
            if thread:
                thread.join(timeout=5.0)
        self._monitoring_active = False
        logger.info("TwinWatcher: stopped")

    @property
    def is_active(self) -> bool:
        return self._monitoring_active

    @property
    def monitoring_error(self) -> str | None:
        return self._monitoring_error

    @property
    def last_event_at(self) -> datetime | None:
        return self._last_event_at

    @property
    def total_patches(self) -> int:
        return self._total_patches

    def status(self) -> dict[str, Any]:
        return {
            "monitoring_active": self._monitoring_active,
            "monitoring_error": self._monitoring_error,
            "last_event_at": self._last_event_at.isoformat() if self._last_event_at else None,
            "total_patches": self._total_patches,
            "watch_paths": [str(path) for path in self._watch_paths],
        }

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._watch_loop()
                if self._stop_event.is_set():
                    break
                self._monitoring_error = "watcher stopped unexpectedly"
            except Exception as exc:
                self._monitoring_error = str(exc)
                logger.warning(
                    "TwinWatcher: watcher error: %s — retrying in %ss",
                    exc,
                    RETRY_DELAY_S,
                )
            if self._stop_event.wait(RETRY_DELAY_S):
                break

    def _watch_loop(self) -> None:
        try:
            from watchfiles import watch
        except ImportError as exc:
            raise RuntimeError("watchfiles not installed") from exc
        if not self._watch_paths:
            raise RuntimeError("no watch paths configured")

        self._monitoring_active = True
        self._monitoring_error = None
        logger.info("TwinWatcher: watchfiles active on %s", self._watch_paths)
        try:
            debounce_ms = max(1, int(self._config.debounce_seconds * 1000))
            for changes in watch(
                *self._watch_paths,
                debounce=debounce_ms,
                rust_timeout=1000,
                yield_on_timeout=True,
            ):
                if self._stop_event.is_set():
                    break
                filtered = self._filter_changes(changes)
                if filtered:
                    self._queue.put(filtered[:MAX_BATCH])
        finally:
            self._monitoring_active = False

    def _filter_changes(self, changes: Any) -> list[tuple[int, str]]:
        latest: dict[str, int] = {}
        for change, raw_path in changes:
            path = Path(raw_path)
            if path.suffix.lower() not in self._config.allowed_extensions:
                continue
            try:
                if path.is_symlink() or is_excluded_path(
                    self._config.project_root,
                    path,
                    self._config.excluded_dirs,
                ):
                    continue
                safe_path = resolve_safe_path(self._config.project_root, path)
            except (OSError, ValueError):
                continue
            change_int = int(change)
            latest[str(safe_path)] = change_int
        return [(change_int, path) for path, change_int in latest.items()]

    def _consume_loop(self) -> None:
        debounce = self._config.debounce_seconds
        while not self._stop_event.is_set():
            try:
                first = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if self._stop_event.is_set():
                break

            all_raw = list(first)
            deadline = time.monotonic() + debounce
            while time.monotonic() < deadline:
                try:
                    all_raw.extend(self._queue.get(timeout=min(0.05, debounce)))
                except queue.Empty:
                    pass

            latest: dict[str, int] = {}
            for change_int, path in all_raw:
                latest[path] = change_int
            changed = [
                (path, _CHANGE_TYPES.get(change_int, "modified"))
                for path, change_int in latest.items()
            ]
            if not changed:
                continue

            try:
                results = self._service.patch(changed)
                applied = [result for result in results if getattr(result, "applied", True)]
                self._monitoring_error = None
                if applied:
                    self._total_patches += len(applied)
                    self._last_event_at = datetime.now(UTC)
                if self._on_patch and applied:
                    try:
                        self._on_patch(applied)
                    except Exception as exc:
                        logger.warning("TwinWatcher: on_patch callback failed: %s", exc)
                for result in applied:
                    logger.debug(
                        "TwinWatcher: patched %s %s +%d/-%d nodes +%d/-%d edges %dms",
                        result.change_type,
                        Path(result.file_path).name,
                        result.nodes_added,
                        result.nodes_removed,
                        result.edges_added,
                        result.edges_removed,
                        result.duration_ms,
                    )
            except Exception as exc:
                self._monitoring_error = str(exc)
                logger.warning("TwinWatcher: patch error: %s", exc)
