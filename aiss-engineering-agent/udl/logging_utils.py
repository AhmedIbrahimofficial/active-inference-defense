"""UDL Structured Logging Utilities — Phase 7.

Provides a CorrelationLogger that wraps the standard Python logger and
automatically includes a correlation_id on every log record. This makes
it possible to trace a security event across all subsystems that handled it.

Usage:
    from udl.logging_utils import get_correlated_logger
    logger = get_correlated_logger(__name__)

    with logger.correlation("event-id-abc123"):
        logger.info("Processing event")     # emits with correlation_id=event-id-abc123
        logger.warning("Suspicious pattern") # same correlation_id

The correlation context is stored in a threading.local so concurrent
subsystems maintain independent correlation chains.

Structured log format (JSON-compatible):
    {"ts": "2026-11-22T10:00:00Z", "level": "INFO", "logger": "udl.etd",
     "msg": "Process scan complete", "correlation_id": "abc123", "pid": 1234}
"""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from datetime import UTC, datetime
from typing import Any

# Thread-local correlation context
_ctx = threading.local()


def get_correlation_id() -> str:
    """Return the current thread's active correlation ID, or empty string."""
    return getattr(_ctx, "correlation_id", "")


def set_correlation_id(cid: str) -> None:
    """Set the current thread's correlation ID."""
    _ctx.correlation_id = cid


@contextlib.contextmanager
def correlation(cid: str):
    """Context manager: set correlation ID for the duration of the block.

    Restores the previous correlation ID on exit.
    """
    previous = get_correlation_id()
    set_correlation_id(cid)
    try:
        yield
    finally:
        set_correlation_id(previous)


class CorrelationFilter(logging.Filter):
    """Logging filter that injects the current correlation_id into every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = get_correlation_id() or "-"
        return True


class StructuredFormatter(logging.Formatter):
    """Log formatter that emits JSON-structured lines for machine parsing.

    Falls back to plain text when json_output=False (default: False).
    """

    def __init__(self, json_output: bool = False) -> None:
        super().__init__()
        self._json = json_output

    def format(self, record: logging.LogRecord) -> str:
        correlation_id = getattr(record, "correlation_id", "-")

        if self._json:
            entry: dict[str, Any] = {
                "ts": datetime.now(UTC).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "msg": record.getMessage(),
                "correlation_id": correlation_id,
            }
            if record.exc_info:
                entry["exc"] = self.formatException(record.exc_info)
            return json.dumps(entry)

        # Plain text with correlation_id suffix
        ts = datetime.now(UTC).strftime("%H:%M:%S.%f")[:-3]
        base = f"{ts} [{record.levelname:8s}] {record.name}: {record.getMessage()}"
        if correlation_id and correlation_id != "-":
            base += f" [corr={correlation_id[:12]}]"
        return base


def configure_udl_logging(
    level: int = logging.INFO,
    json_output: bool = False,
) -> None:
    """Configure UDL structured logging for the udl.* namespace.

    Call once at application startup (from main.py serve()).
    """
    udl_logger = logging.getLogger("udl")
    udl_logger.setLevel(level)

    if not udl_logger.handlers:
        handler = logging.StreamHandler()
        handler.setLevel(level)
        handler.addFilter(CorrelationFilter())
        handler.setFormatter(StructuredFormatter(json_output=json_output))
        udl_logger.addHandler(handler)
        udl_logger.propagate = False


def get_correlated_logger(name: str) -> logging.Logger:
    """Get a logger for the given name with the CorrelationFilter pre-attached.

    The filter injects correlation_id from the thread-local context into
    every log record emitted by this logger.
    """
    logger = logging.getLogger(name)
    # Only add filter once
    for f in logger.filters:
        if isinstance(f, CorrelationFilter):
            return logger
    logger.addFilter(CorrelationFilter())
    return logger
