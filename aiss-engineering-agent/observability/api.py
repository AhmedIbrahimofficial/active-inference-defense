"""Authenticated observability query, ingestion, and SSE APIs."""

from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from observability.service import get_service
from udl.auth import require_api_key

router = APIRouter(prefix="/api/engineering/observability", tags=["observability"])


def _service():
    return get_service()


@contextmanager
def _storage_span(name: str):
    with _service().span(
        name,
        component_id="api",
        kind="database",
        attributes={"db.system": "sqlite"},
    ):
        yield


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str, separators=(',', ':'))}\n\n"


@router.get("/overview", dependencies=[Depends(require_api_key)])
async def overview() -> dict[str, Any]:
    return _service().overview()


@router.get("/logs", dependencies=[Depends(require_api_key)])
async def logs(
    limit: int = Query(default=100, ge=1, le=500),
    severity: str = Query(default="", max_length=20),
    component: str = Query(default="", max_length=200),
    trace_id: str = Query(default="", max_length=200),
    operation_id: str = Query(default="", max_length=200),
    event_type: str = Query(default="", max_length=200),
    search: str = Query(default="", max_length=300),
    since: datetime | None = None,
) -> dict[str, Any]:
    with _storage_span("observability.query.logs"):
        records = _service().store.query_logs(
            limit=limit, severity=severity, component=component, trace_id=trace_id,
            operation_id=operation_id, event_type=event_type, search=search, since=since,
        )
    return {"logs": records, "count": len(records)}


@router.get("/metrics", dependencies=[Depends(require_api_key)])
async def metrics(
    limit: int = Query(default=500, ge=1, le=2000),
    names: list[str] | None = Query(default=None),
    component: str = Query(default="", max_length=200),
    since: datetime | None = None,
    latest_only: bool = False,
) -> dict[str, Any]:
    with _storage_span("observability.query.metrics"):
        store = _service().store
        records = store.latest_metrics() if latest_only else store.query_metrics(
            names=names, component=component, since=since, limit=limit
        )
    return {"metrics": records, "count": len(records)}


@router.get("/traces", dependencies=[Depends(require_api_key)])
async def traces(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    with _storage_span("observability.list_traces"):
        records = _service().store.list_traces(limit)
    return {"traces": records, "count": len(records)}


@router.get("/traces/{trace_id}", dependencies=[Depends(require_api_key)])
async def trace(trace_id: str) -> dict[str, Any]:
    with _storage_span("observability.get_trace"):
        records = _service().store.get_trace(trace_id[:200])
    if not records:
        raise HTTPException(status_code=404, detail="Trace not found")
    return {"trace_id": trace_id, "spans": records}


@router.get("/operations/{operation_id}", dependencies=[Depends(require_api_key)])
async def operation(operation_id: str) -> dict[str, Any]:
    with _storage_span("observability.get_operation"):
        result = _service().store.get_operation(operation_id[:200])
    if not any(result.values()):
        raise HTTPException(status_code=404, detail="Operation not found")
    return {"operation_id": operation_id, **result}


@router.get("/events", dependencies=[Depends(require_api_key)])
async def events(
    after_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    severity: str = Query(default="", max_length=20),
    source: str = Query(default="", max_length=300),
    event_type: str = Query(default="", max_length=300),
    correlation_id: str = Query(default="", max_length=200),
    trace_id: str = Query(default="", max_length=200),
    operation_id: str = Query(default="", max_length=200),
) -> dict[str, Any]:
    with _storage_span("observability.query.events"):
        store = _service().store
        records = store.query_events(
            after_seq=after_seq, limit=limit, severity=severity, source=source,
            event_type=event_type, correlation_id=correlation_id, trace_id=trace_id,
            operation_id=operation_id,
        )
    cursor = records[-1]["seq"] if records else after_seq
    return {"events": records, "count": len(records), "next_after_seq": cursor}


@router.get("/health", dependencies=[Depends(require_api_key)])
async def health() -> dict[str, Any]:
    with _storage_span("observability.query.health"):
        return {"health": _service().store.get_health()}


@router.get("/deliveries", dependencies=[Depends(require_api_key)])
async def deliveries() -> dict[str, Any]:
    with _storage_span("observability.delivery_stats"):
        return _service().hub.stats()


@router.post("/deliveries/retry", dependencies=[Depends(require_api_key)])
async def retry_deliveries(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    return {"retried": _service().hub.retry_dead(limit)}


@router.post("/retention", dependencies=[Depends(require_api_key)])
async def retention() -> dict[str, Any]:
    return _service().store.archive_and_prune()


@router.post("/ingest", dependencies=[Depends(require_api_key)])
async def ingest(request: Request) -> dict[str, Any]:
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > 1_048_576:
            raise HTTPException(status_code=413, detail="Telemetry payload exceeds 1 MiB")
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON telemetry payload") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Telemetry payload must be an object")
    kind = payload.get("kind")
    data = payload.get("payload")
    if kind not in ("metric", "event") or not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Expected kind=metric|event and object payload")
    accepted = _service().ingest_node(str(kind), data)
    if not accepted:
        raise HTTPException(status_code=422, detail="Telemetry payload could not be accepted")
    return {"accepted": True, "kind": kind}


async def _stream_events(service: Any, cursors: dict[str, int]):
    while True:
        try:
            with service.span("observability.stream.read", component_id="api", kind="database", attributes={"db.system": "sqlite"}):
                batch = await asyncio.to_thread(service.store.stream_since, **cursors, limit=200)
        except asyncio.CancelledError:
            break
        except Exception:
            yield _sse("observability_error", {"reason": "storage read failed", "at": datetime.now(UTC).isoformat()})
            await asyncio.sleep(2)
            continue
        emitted = False
        for kind in ("logs", "metrics", "events", "health"):
            if batch[kind]:
                yield _sse(kind, {"records": batch[kind]})
                emitted = True
        cursors = batch["cursors"]
        if not emitted:
            yield ": heartbeat\n\n"
        await asyncio.sleep(1)


@router.get("/stream", dependencies=[Depends(require_api_key)])
async def stream(
    log_seq: int = Query(default=0, ge=0),
    metric_seq: int = Query(default=0, ge=0),
    event_seq: int = Query(default=0, ge=0),
    health_seq: int = Query(default=0, ge=0),
) -> StreamingResponse:
    service = _service()
    cursors = {"log_seq": log_seq, "metric_seq": metric_seq, "event_seq": event_seq, "health_seq": health_seq}
    return StreamingResponse(
        _stream_events(service, cursors),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )
