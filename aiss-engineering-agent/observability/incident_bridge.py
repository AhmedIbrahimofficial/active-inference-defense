"""Durable handoff from actionable observability failures to existing incidents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from observability.hub import EventHub
from observability.models import EventRecord


class ObservabilityIncidentBridge:
    def __init__(
        self,
        db_path: Path,
        *,
        project_root: Path | None = None,
        orchestrator: Any | None = None,
    ) -> None:
        if orchestrator is None:
            from orchestrator import EngineeringOrchestrator

            orchestrator = EngineeringOrchestrator(db_path=db_path, project_root=project_root)
        self._orchestrator = orchestrator

    def attach(self, hub: EventHub) -> None:
        hub.subscribe(
            "engineering-incidents",
            self.handle,
            event_types=["api.request_failed", "node.*", "frontend.*", "dashboard.*", "worker.*"],
        )

    def handle(self, event: EventRecord) -> tuple[str, bool]:
        if event.severity not in ("error", "critical"):
            return "", False
        payload = event.payload if isinstance(event.payload, dict) else {}
        detail = (
            payload.get("message")
            or payload.get("error")
            or payload.get("reason")
            or payload.get("route")
            or event.event_type
        )
        description = f"{event.event_type}: {str(detail)[:1000]}"
        source_ref = event.source_ref or f"obs_events:{event.event_id}"
        metadata = {
            "observability_event": event.model_dump(mode="json"),
            "evidence_ref": source_ref,
            "automatic_repair": False,
            "repair_authorization": "required",
            "handoff": "investigate_existing_incident",
        }
        return self._orchestrator.create_incident_from_detection(
            detection_id=event.event_id,
            description=description,
            source=f"observability:{event.source or event.component_id or 'runtime'}",
            metadata=metadata,
            input_refs=[source_ref],
        )

    def close(self) -> None:
        self._orchestrator.close()
