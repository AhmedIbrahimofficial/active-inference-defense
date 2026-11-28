"""UDL Subsystem 10 — Unified Security Response (USR).

Central coordination layer that subscribes to all 9 other subsystems'
events, correlates them into incidents, maintains the SecurityState, and
coordinates multi-subsystem response workflows.

SSE Integration:
  The USR publishes SecurityState updates to the SSE_Bridge, which forwards
  them as `udl_state` events to the dashboard. The `sse_integration` health
  field is set to `healthy` only when BOTH:
  1. The SSE connection from Node.js to port 8180 is active
  2. At least one `udl_state` event has been delivered to a client in the last 60s
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import UTC, datetime
from typing import Any

from udl.events.bus import EventBus
from udl.events.models import (
    EventSeverity,
    EventType,
    ModuleHealthRecord,
    SecurityState,
    SubsystemID,
    UnifiedSecurityEvent,
)
from udl.policy.store import PolicyStore
from udl.store import UDLStore
from udl.subsystems.usr.response_workflows import ResponseWorkflowEngine, WorkflowStage

logger = logging.getLogger(__name__)

# Subsystems tracked by USR
_ALL_SUBSYSTEMS = [
    SubsystemID.ZTAC, SubsystemID.ETD, SubsystemID.DPPG, SubsystemID.NDI,
    SubsystemID.ISP, SubsystemID.ASM, SubsystemID.ATAE, SubsystemID.TCE,
    SubsystemID.DRR,
]


class UnifiedSecurityResponse:
    """Subsystem 10 — coordinates all UDL subsystems into one defense layer.

    Subscribes to all event subjects, correlates related events into
    incidents, maintains the global SecurityState, and produces response
    workflows. Publishes SecurityState via the SSE bridge.
    """

    def __init__(
        self,
        event_bus: EventBus,
        policy_store: PolicyStore,
        udl_store: UDLStore,
    ) -> None:
        self._bus = event_bus
        self._policy = policy_store
        self._store = udl_store
        self._unsubscribe_fns: list = []
        self._running = False
        self._health_track: dict[str, dict[str, Any]] = {}
        self._health_track_lock = threading.Lock()
        self._sse_last_delivery_ts: float = 0.0
        self._sse_active: bool = False
        self._sse_state_published_count: int = 0
        # Phase 5: response workflow engine (previously dead table)
        self._workflow_engine = ResponseWorkflowEngine(udl_store)

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        """Subscribe to all subsystem events and begin coordination."""
        if self._running:
            return
        self._running = True

        # Subscribe to ALL events from ALL subsystems
        for sub in _ALL_SUBSYSTEMS:
            unsub = self._bus.subscribe(sub, self._handle_event)
            self._unsubscribe_fns.append(unsub)

        # Also subscribe to USR's own events for health tracking
        unsub = self._bus.subscribe(SubsystemID.USR, self._handle_event)
        self._unsubscribe_fns.append(unsub)

        logger.info("USR: started, subscribed to %d subsystem event streams", len(_ALL_SUBSYSTEMS))

    def stop(self) -> None:
        """Unsubscribe and stop coordination."""
        for unsub in self._unsubscribe_fns:
            try:
                unsub()
            except Exception:
                pass
        self._unsubscribe_fns.clear()
        self._running = False
        logger.info("USR: stopped")

    # ── Event handling ────────────────────────────────────────────────

    def _handle_event(self, event: UnifiedSecurityEvent) -> None:
        """Process an incoming event from any subsystem."""
        # Update health tracking — thread-safe
        with self._health_track_lock:
            self._health_track[event.source_subsystem.value] = {
                "status": "healthy",
                "last_seen": time.time(),
            }

        # Handle HIGH/CRITICAL events
        if event.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL):
            self._handle_high_severity(event)

        # Handle specific event types
        if event.event_type == EventType.MODULE_HEALTH:
            self._handle_module_health(event)
        elif event.event_type == EventType.BEHAVIOR_FINDING:
            self._correlate_finding(event)
        elif event.event_type == EventType.NETWORK_FINDING:
            self._correlate_finding(event)
        elif event.event_type == EventType.IDENTITY_FINDING:
            self._correlate_finding(event)
        elif event.event_type == EventType.EXPOSURE_FINDING:
            self._correlate_finding(event)

        # Update security state on significant events
        if event.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL):
            self.update_security_state()

    def _handle_high_severity(self, event: UnifiedSecurityEvent) -> None:
        """Handle a high or critical severity event — create incident + response workflow."""
        if event.event_type in (
            EventType.BEHAVIOR_FINDING,
            EventType.NETWORK_FINDING,
            EventType.IDENTITY_FINDING,
            EventType.EXPOSURE_FINDING,
            EventType.INTEGRITY_MISMATCH,
            EventType.VULNERABILITY_FOUND,
        ):
            correlation_id = event.correlation_id or event.event_id
            existing = self._store.get_incidents(limit=50)
            for inc in existing:
                if inc.get("correlation_id") == correlation_id and inc.get("state") != "resolved":
                    return  # Already tracked

            inc_id = self._store.create_incident(
                description=event.payload.get("description", f"{event.event_type.value} from {event.source_subsystem.value}"),
                severity=event.severity.value,
                source_subsystem=event.source_subsystem.value,
                correlation_id=correlation_id,
            )
            logger.info(
                "USR: incident created for %s correlation=%s",
                event.event_type.value,
                correlation_id[:8],
            )
            # Phase 5: automatically open a response workflow for every new incident
            try:
                self._workflow_engine.create_workflow(
                    incident_id=inc_id,
                    actor="udl_usr",
                    metadata={
                        "source_event_type": event.event_type.value,
                        "source_subsystem": event.source_subsystem.value,
                        "severity": event.severity.value,
                    },
                )
            except Exception as exc:
                logger.warning("USR: workflow creation failed for incident %s: %s", inc_id[:8], exc)

    def _correlate_finding(self, event: UnifiedSecurityEvent) -> None:
        """Correlate a finding with other recent events using correlation_id."""
        if not event.correlation_id:
            return

        # Get all events with the same correlation_id
        related = self._bus.get_events_by_correlation(event.correlation_id)
        if len(related) > 1:
            # Multiple subsystems reported on the same correlation — link them
            logger.info(
                "USR: correlated %d events under correlation_id=%s",
                len(related),
                event.correlation_id[:8],
            )

    def _handle_module_health(self, event: UnifiedSecurityEvent) -> None:
        """Track module health from health events."""
        sub_id = event.payload.get("subsystem_id", event.source_subsystem.value)
        status = event.payload.get("status", "unknown")
        with self._health_track_lock:
            self._health_track[sub_id] = {
                "status": status,
                "last_seen": time.time(),
            }
        # Persist health record
        self._store.save_module_health(
            subsystem_id=sub_id,
            status=status,
            sse_integration=self.get_sse_integration_status(),
            consecutive_failures=event.payload.get("consecutive_failures", 0),
            details=event.payload,
        )

    # ── Security State ────────────────────────────────────────────────

    def update_security_state(self) -> SecurityState:
        """Recalculate and persist the current SecurityState.

        Also publishes a SecurityState event to the Event Bus for SSE delivery.
        Thread-safe: takes a snapshot of _health_track under the lock.
        """
        # Count active incidents
        incidents = self._store.get_incidents(limit=1000)
        active = [i for i in incidents if i.get("state") in ("detected", "investigating", "containing")]

        # Take snapshot of health_track under lock
        with self._health_track_lock:
            health_snapshot = dict(self._health_track)

        # Determine posture and risk level.
        critical_count = sum(1 for i in active if i.get("severity") == "critical")
        high_count = sum(1 for i in active if i.get("severity") == "high")

        if critical_count > 0:
            posture = "critical"
            risk_level = "critical"
        elif high_count > 0:
            posture = "elevated"
            risk_level = "high"
        elif len(active) > 0:
            posture = "elevated"
            risk_level = "medium"
        elif len(health_snapshot) == 0:
            posture = "unknown"
            risk_level = "low"
        else:
            now_ts = time.time()
            unhealthy = [
                sub for sub, info in health_snapshot.items()
                if (now_ts - info.get("last_seen", 0)) > 120
                or info.get("status") not in ("healthy",)
            ]
            if unhealthy:
                posture = "degraded"
                risk_level = "medium"
            else:
                posture = "secure"
                risk_level = "low"

        # Determine active subsystems (reported healthy in last 120s)
        now = time.time()
        active_subs = [
            sub for sub, info in health_snapshot.items()
            if (now - info.get("last_seen", 0)) < 120 and info.get("status") == "healthy"
        ]

        subsystem_health = {
            sub: info.get("status", "unknown")
            for sub, info in health_snapshot.items()
        }

        # Persist
        row_id = self._store.save_security_state(
            posture=posture,
            risk_level=risk_level,
            active_incidents=len(active),
            active_subsystems=active_subs,
            subsystem_health=subsystem_health,
            sse_published=False,
        )

        # Publish SecurityState event for SSE bridge to pick up
        state = SecurityState(
            posture=posture,
            active_incident_count=len(active),
            active_subsystems=active_subs,
            risk_level=risk_level,
            subsystem_health=subsystem_health,
        )
        self._bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.USR,
            event_type=EventType.SECURITY_STATE_UPDATED,
            severity=EventSeverity.INFO,
            payload={
                **state.model_dump(mode="json"),
                "store_row_id": row_id,
            },
        ))

        logger.info("USR: security state updated posture=%s risk=%s incidents=%d", posture, risk_level, len(active))
        return state

    # ── SSE Integration ───────────────────────────────────────────────

    def mark_sse_delivered(self) -> None:
        """Called by the SSE bridge when a udl_state event is delivered to a client."""
        self._sse_last_delivery_ts = time.time()
        self._sse_state_published_count += 1

        # Mark the latest security state as published
        state = self._store.get_latest_security_state()
        if state and not state.get("sse_published"):
            self._store.mark_security_state_published(state["id"])

    def set_sse_active(self, active: bool) -> None:
        """Called by the SSE bridge when the connection to port 8180 is established/lost."""
        self._sse_active = active
        logger.info("USR: SSE connection %s", "active" if active else "lost")

    def get_sse_integration_status(self) -> str:
        """Return SSE integration health: 'healthy' only if BOTH conditions met.

        1. SSE connection from Node.js to port 8180 is active
        2. At least one udl_state event delivered to a client in the last 60s
        """
        if not self._sse_active:
            return "down"
        elapsed = time.time() - self._sse_last_delivery_ts
        if elapsed > 60 or self._sse_state_published_count == 0:
            return "degraded"
        return "healthy"

    def get_state_for_sse(self) -> dict[str, Any]:
        """Get the current SecurityState formatted for SSE delivery.

        Returns a dict suitable for JSON serialization as a udl_state SSE event.
        """
        state = self._store.get_latest_security_state()
        if state is None:
            return {
                "security_posture": "unknown",
                "active_incident_count": 0,
                "active_subsystems": [],
                "risk_level": "low",
                "event_timestamp": datetime.now(UTC).isoformat(),
            }
        return {
            "security_posture": state.get("posture", "unknown"),
            "active_incident_count": state.get("active_incidents", 0),
            "active_subsystems": state.get("active_subsystems", []),
            "risk_level": state.get("risk_level", "low"),
            "event_timestamp": state.get("timestamp", datetime.now(UTC).isoformat()),
        }

    # ── Module health ─────────────────────────────────────────────────

    def check_all_module_health(self) -> dict[str, str]:
        """Check health of all UDL subsystems based on last event time."""
        now = time.time()
        result: dict[str, str] = {}
        with self._health_track_lock:
            snapshot = dict(self._health_track)
        for sub in _ALL_SUBSYSTEMS:
            info = snapshot.get(sub.value)
            if info is None:
                result[sub.value] = "unknown"
            elif (now - info.get("last_seen", 0)) > 120:
                result[sub.value] = "degraded"
            else:
                result[sub.value] = info.get("status", "unknown")
        # Add SSE integration health
        result["sse_integration"] = self.get_sse_integration_status()
        return result

    # ── Emergency stop ───────────────────────────────────────────────

    def is_emergency_stop_active(self) -> bool:
        return self._store.is_emergency_stop_active()

    # ── Response workflow access ──────────────────────────────────────

    @property
    def workflow_engine(self) -> ResponseWorkflowEngine:
        """Access the ResponseWorkflowEngine for incident workflow management."""
        return self._workflow_engine
