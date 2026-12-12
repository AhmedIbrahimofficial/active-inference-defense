"""ASGI request tracing and real API telemetry."""

from __future__ import annotations

import time
from typing import Any

from observability.context import current_context, parse_traceparent


class ObservabilityMiddleware:
    def __init__(self, app: Any, service: Any) -> None:
        self.app = app
        self.service = service

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope.get("headers", [])}
        trace_id, parent_span_id = parse_traceparent(headers.get("traceparent", ""))
        request_id = headers.get("x-request-id", "")[:200]
        operation_id = headers.get("x-operation-id", "")[:200]
        correlation_id = headers.get("x-correlation-id", "")[:200]
        method = str(scope.get("method", "GET"))
        route = str(scope.get("route", scope.get("path", "")))[:500]
        started = time.perf_counter()
        status = 500

        async def observed_send(message: dict[str, Any]) -> None:
            nonlocal status
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 500))
                trace = current_context()
                if trace.trace_id:
                    message.setdefault("headers", []).append((
                        b"x-aiss-trace-id", trace.trace_id.encode("ascii")
                    ))
            await send(message)

        try:
            with self.service.span(
                f"{method} {route}",
                component_id="api",
                kind="api",
                trace_id=trace_id or request_id,
                parent_span_id=parent_span_id,
                operation_id=operation_id,
                correlation_id=correlation_id,
                attributes={"http.method": method, "http.route": route},
            ) as span:
                try:
                    await self.app(scope, receive, observed_send)
                except Exception:
                    span.status = "error"
                    raise
                else:
                    span.attributes["http.status_code"] = status
        finally:
            self.service.record_request(method, route, status, (time.perf_counter() - started) * 1000)
