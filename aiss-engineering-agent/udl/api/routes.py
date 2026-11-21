"""UDL FastAPI routes — endpoints under /api/udl/.

Provides:
- GET  /api/udl/state            — current SecurityState
- GET  /api/udl/events           — recent UnifiedSecurityEvents
- GET  /api/udl/incidents        — active incidents
- GET  /api/udl/incidents/{id}   — single incident detail
- GET  /api/udl/health           — module health for all subsystems
- GET  /api/udl/policy/audit      — policy audit trail
- GET  /api/udl/policy/permissions — per-subsystem permission levels
- PATCH /api/udl/policy/permissions — update a subsystem's permission level
- POST /api/udl/emergency-stop   — activate/deactivate emergency stop
- GET  /api/udl/emergency-stop   — emergency stop status
- GET  /api/udl/stats            — aggregate statistics
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Body, HTTPException

from udl.events.bus import EventBus
from udl.events.models import SubsystemID
from udl.policy.store import PolicyStore
from udl.store import UDLStore

router = APIRouter(prefix="/api/udl", tags=["udl"])

# ── Shared instances ─────────────────────────────────────────────────

_event_bus: EventBus | None = None
_policy_store: PolicyStore | None = None
_udl_store: UDLStore | None = None
_udl_core: Any = None  # UDLCore instance — provides access to USR for SSE health


def init_udl(
    event_bus: EventBus,
    policy_store: PolicyStore,
    udl_store: UDLStore,
    udl_core: Any = None,
) -> None:
    """Initialize shared UDL state. Called once at startup."""
    global _event_bus, _policy_store, _udl_store, _udl_core
    _event_bus = event_bus
    _policy_store = policy_store
    _udl_store = udl_store
    _udl_core = udl_core


def _require_init() -> tuple[EventBus, PolicyStore, UDLStore]:
    if _event_bus is None or _policy_store is None or _udl_store is None:
        raise HTTPException(status_code=503, detail="UDL not initialized")
    return _event_bus, _policy_store, _udl_store


# ── Security State ───────────────────────────────────────────────────


@router.get("/state")
async def get_state() -> dict[str, Any]:
    """Get the current SecurityState of the protected device."""
    _, _, store = _require_init()
    state = store.get_latest_security_state()
    if state is None:
        return {
            "posture": "unknown",
            "risk_level": "low",
            "active_incidents": 0,
            "active_subsystems": [],
            "subsystem_health": {},
            "timestamp": None,
            "sse_published": False,
        }
    return state


# ── Events ────────────────────────────────────────────────────────────


@router.get("/events")
async def get_events(
    limit: int = 100,
    subsystem: str = "",
    severity: str = "",
) -> list[dict[str, Any]]:
    """Get recent UnifiedSecurityEvents from the audit log."""
    bus, _, _ = _require_init()
    sub = SubsystemID(subsystem) if subsystem and subsystem in [s.value for s in SubsystemID] else None
    sev = severity if severity else None
    return bus.get_events(subsystem=sub, severity=sev, limit=limit)


@router.get("/events/stats")
async def get_event_stats() -> dict[str, Any]:
    """Get aggregate event statistics."""
    bus, _, _ = _require_init()
    total = bus.get_event_count()
    # Count by severity
    rows = bus.conn.execute(
        "SELECT severity, COUNT(*) as cnt FROM udl_events GROUP BY severity"
    ).fetchall()
    by_severity = {row["severity"]: row["cnt"] for row in rows}
    # Count by subsystem
    rows = bus.conn.execute(
        "SELECT source_subsystem, COUNT(*) as cnt FROM udl_events GROUP BY source_subsystem"
    ).fetchall()
    by_subsystem = {row["source_subsystem"]: row["cnt"] for row in rows}
    return {
        "total_events": total,
        "by_severity": by_severity,
        "by_subsystem": by_subsystem,
    }


# ── Incidents ─────────────────────────────────────────────────────────


@router.get("/incidents")
async def get_incidents(state: str = "", limit: int = 50) -> list[dict[str, Any]]:
    """Get active security incidents."""
    _, _, store = _require_init()
    return store.get_incidents(state=state, limit=limit)


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str) -> dict[str, Any]:
    """Get a single incident by ID, including its correlated events."""
    bus, _, store = _require_init()
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    # Get correlated events
    corr_id = incident.get("correlation_id", "")
    events = bus.get_events_by_correlation(corr_id) if corr_id else []
    incident["correlated_events"] = events
    return incident


# ── Module Health ─────────────────────────────────────────────────────


@router.get("/health")
async def get_health() -> dict[str, Any]:
    """Get module health status for all UDL subsystems."""
    _, _, store = _require_init()
    records = store.get_module_health()
    emergency = store.is_emergency_stop_active()
    return {
        "emergency_stop_active": emergency,
        "subsystems": records,
        "subsystem_count": len(records),
    }


# ── Policy ────────────────────────────────────────────────────────────


@router.get("/policy/audit")
async def get_policy_audit(subsystem: str = "", limit: int = 100) -> list[dict[str, Any]]:
    """Get policy audit trail."""
    _, policy, _ = _require_init()
    return policy.get_audit_trail(subsystem=subsystem, limit=limit)


@router.get("/policy/permissions")
async def get_permissions() -> dict[str, str]:
    """Get per-subsystem permission levels."""
    _, policy, _ = _require_init()
    result = {}
    for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
        result[sub] = policy.get_permission_level(sub)
    return result


@router.patch("/policy/permissions")
async def update_permissions(
    subsystem: str = Body(..., embed=True),
    permission_level: str = Body(..., embed=True),
) -> dict[str, Any]:
    """Update a subsystem's permission level."""
    _, policy, _ = _require_init()
    try:
        policy.set_permission_level(subsystem, permission_level)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "subsystem": subsystem, "permission_level": permission_level}


# ── Emergency Stop ────────────────────────────────────────────────────


@router.get("/emergency-stop")
async def get_emergency_stop() -> dict[str, Any]:
    """Get emergency stop status."""
    _, _, store = _require_init()
    return {"active": store.is_emergency_stop_active()}


@router.post("/emergency-stop")
async def set_emergency_stop(active: bool = Body(..., embed=True)) -> dict[str, Any]:
    """Activate or deactivate the global emergency stop.

    When active, all subsystems are placed in READ_ONLY mode and no
    ContainmentAction or modification is executed.
    """
    _, policy, store = _require_init()
    store.set_emergency_stop(active)
    if active:
        policy.set_all_permissions("read_only")
    return {"ok": True, "active": active}


# ── SSE Health Reporting ──────────────────────────────────────────────
# These endpoints are called by the Node.js SSE bridge to report
# connection and delivery health back to the USR subsystem.


@router.post("/sse/active")
async def set_sse_active(active: bool = Body(..., embed=True)) -> dict[str, Any]:
    """Report SSE connection health from the Node.js bridge."""
    if _udl_core is None:
        raise HTTPException(status_code=503, detail="UDL core not initialized")
    _udl_core.usr.set_sse_active(active)
    return {"ok": True, "active": active}


@router.post("/sse/delivered")
async def mark_sse_delivered() -> dict[str, Any]:
    """Report that a SecurityState update was delivered via SSE."""
    if _udl_core is None:
        raise HTTPException(status_code=503, detail="UDL core not initialized")
    _udl_core.usr.mark_sse_delivered()
    return {"ok": True}


# ── Stats ─────────────────────────────────────────────────────────────


@router.get("/stats")
async def get_stats() -> dict[str, Any]:
    """Get aggregate UDL statistics."""
    bus, _, store = _require_init()
    total_events = bus.get_event_count()
    incidents = store.get_incidents(limit=1000)
    active_incidents = [i for i in incidents if i.get("state") in ("detected", "investigating", "containing")]
    emergency = store.is_emergency_stop_active()
    state = store.get_latest_security_state()
    return {
        "total_events": total_events,
        "total_incidents": len(incidents),
        "active_incidents": len(active_incidents),
        "emergency_stop_active": emergency,
        "current_posture": state.get("posture", "unknown") if state else "unknown",
        "current_risk_level": state.get("risk_level", "low") if state else "low",
    }
