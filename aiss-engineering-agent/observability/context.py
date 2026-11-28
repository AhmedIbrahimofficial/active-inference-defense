"""Async-safe correlation context for AISS operations and traces."""

from __future__ import annotations

import secrets
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Iterator


@dataclass(frozen=True)
class TraceContext:
    trace_id: str = ""
    span_id: str = ""
    parent_span_id: str = ""
    operation_id: str = ""
    component_id: str = ""
    correlation_id: str = ""


_context: ContextVar[TraceContext] = ContextVar("aiss_trace_context", default=TraceContext())


def new_id(size: int = 16) -> str:
    return secrets.token_hex(size)


def current_context() -> TraceContext:
    return _context.get()


@contextmanager
def bind_context(
    *,
    trace_id: str = "",
    operation_id: str = "",
    component_id: str = "",
    correlation_id: str = "",
) -> Iterator[TraceContext]:
    current = current_context()
    updated = replace(
        current,
        trace_id=trace_id or current.trace_id or new_id(),
        operation_id=operation_id or current.operation_id or new_id(),
        component_id=component_id or current.component_id,
        correlation_id=correlation_id or current.correlation_id,
    )
    token = _context.set(updated)
    try:
        yield updated
    finally:
        _context.reset(token)


@contextmanager
def span_context(
    name: str,
    *,
    component_id: str = "",
    trace_id: str = "",
    parent_span_id: str = "",
    operation_id: str = "",
    correlation_id: str = "",
) -> Iterator[TraceContext]:
    current = current_context()
    trace_id = trace_id or current.trace_id or new_id()
    parent_span_id = parent_span_id or current.span_id
    updated = TraceContext(
        trace_id=trace_id,
        span_id=new_id(),
        parent_span_id=parent_span_id,
        operation_id=operation_id or current.operation_id or new_id(),
        component_id=component_id or current.component_id,
        correlation_id=correlation_id or current.correlation_id,
    )
    token = _context.set(updated)
    try:
        yield updated
    finally:
        _context.reset(token)


def parse_traceparent(value: str) -> tuple[str, str]:
    parts = value.strip().split("-")
    if len(parts) != 4 or parts[0] != "00":
        return "", ""
    trace_id, span_id = parts[1], parts[2]
    if len(trace_id) != 32 or len(span_id) != 16:
        return "", ""
    try:
        int(trace_id, 16)
        int(span_id, 16)
    except ValueError:
        return "", ""
    if not trace_id.strip("0") or not span_id.strip("0"):
        return "", ""
    return trace_id, span_id
