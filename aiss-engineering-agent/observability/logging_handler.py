"""Python logging integration for the Unified Observability Layer."""

from __future__ import annotations

import logging
import threading
from typing import Any

from observability.context import current_context
from observability.models import LogRecord
from observability.redaction import redact

_RESERVED = frozenset({
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename", "module",
    "exc_info", "exc_text", "stack_info", "lineno", "funcName", "created", "msecs",
    "relativeCreated", "thread", "threadName", "processName", "process", "taskName",
    "component_id", "event_id", "operation_id", "trace_id", "span_id", "event_type",
    "source_ref", "subsystems", "metadata",
})


class ObservabilityLogHandler(logging.Handler):
    def __init__(self, store: Any, failure_callback: Any = None) -> None:
        super().__init__(level=logging.DEBUG)
        self.store = store
        self.failure_callback = failure_callback
        self._local = threading.local()

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._local, "active", False):
            return
        self._local.active = True
        try:
            self._emit(record)
        finally:
            self._local.active = False

    def _emit(self, record: logging.LogRecord) -> None:
        try:
            context = current_context()
            extras = {key: value for key, value in record.__dict__.items() if key not in _RESERVED}
            metadata = record.__dict__.get("metadata", {})
            if not isinstance(metadata, dict):
                metadata = {"value": metadata}
            else:
                metadata = dict(metadata)
            metadata.update(extras)
            subsystems = record.__dict__.get("subsystems", [])
            if isinstance(subsystems, str):
                subsystems = [subsystems]
            source_ref = record.__dict__.get("source_ref") or f"{record.pathname}:{record.lineno}"
            log_record = LogRecord(
                timestamp=record.created,
                component_id=str(record.__dict__.get("component_id") or context.component_id or record.name),
                component_name=record.name,
                event_id=str(record.__dict__.get("event_id") or ""),
                severity=record.levelname.lower(),
                operation_id=str(record.__dict__.get("operation_id") or context.operation_id),
                trace_id=str(record.__dict__.get("trace_id") or context.trace_id),
                span_id=str(record.__dict__.get("span_id") or context.span_id),
                event_type=str(record.__dict__.get("event_type") or "log"),
                message=record.getMessage(),
                error_details=self.formatException(record.exc_info) if record.exc_info else (record.exc_text or ""),
                context=redact(metadata),
                source_ref=source_ref,
                subsystem_refs=[str(item) for item in subsystems][:50],
                metadata=redact(metadata),
            )
            if not self.store.save_log(log_record) and self.failure_callback:
                self.failure_callback("logging")
        except Exception as exc:
            if self.failure_callback:
                self.failure_callback("logging", exc)
            else:
                self.handleError(record)


def attach_logging(store: Any, failure_callback: Any = None) -> ObservabilityLogHandler:
    root = logging.getLogger()
    for handler in root.handlers:
        if isinstance(handler, ObservabilityLogHandler):
            return handler
    handler = ObservabilityLogHandler(store, failure_callback)
    root.addHandler(handler)
    return handler


def detach_logging(handler: logging.Handler) -> None:
    logging.getLogger().removeHandler(handler)
    handler.close()
