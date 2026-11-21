"""Module 2 — Runtime-to-Code Mapper (Capability D).

Connects NormalizedEvents to Module 1 code intelligence structures.

Mapping chain:
  RuntimeException → Stack Frame → Function → Source File → Component → Dependencies

When the mapping is uncertain, we set code_mapping_confidence < 0.5 and
populate only the fields we can confirm.  We never invent a code entity
mapping.

Mapping strategies (applied in priority order):
  1. Exact: event carries related_file + related_function already extracted
     from traceback.  Look up in CodeIntelligenceSnapshot.
  2. File only: event has related_file, no function.  Map to file entity.
  3. Error type: match error_type against known exception types in code
     entities (class names).
  4. Source component name: match event.source against module/package names
     in the KnowledgeGraph.
  5. No mapping: set freshness = NOT_INSTRUMENTED, confidence = 0.0.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from intelligence.runtime.runtime_models import (
    NormalizedEvent,
    ObservationFreshness,
)

logger = logging.getLogger(__name__)


class RuntimeCodeMapper:
    """Maps NormalizedEvents to code entities.

    Requires a code intelligence snapshot (from Part 2) and optionally
    a KnowledgeGraph (from Part 1).  Both are optional — when absent,
    mapping degrades gracefully.
    """

    def __init__(
        self,
        code_snapshot: Any | None = None,
        knowledge_graph: Any | None = None,
        project_root: str = "",
    ) -> None:
        self._code_snapshot = code_snapshot
        self._kg = knowledge_graph
        self._project_root = project_root

        # Build lookup indexes from code snapshot when available
        self._file_index: dict[str, str] = {}       # normalized_path → entity_id
        self._function_index: dict[str, list[str]] = {}  # function_name → [entity_id]
        self._class_index: dict[str, list[str]] = {}     # class_name → [entity_id]
        self._module_index: dict[str, str] = {}     # module_name → entity_id

        if code_snapshot:
            self._build_indexes(code_snapshot)

    def _build_indexes(self, snapshot: Any) -> None:
        """Build lookup indexes from a CodeIntelligenceSnapshot."""
        try:
            for entity in getattr(snapshot, "entities", []):
                eid = getattr(entity, "entity_id", "")
                etype = str(getattr(entity, "entity_type", ""))
                file_path = getattr(entity, "file_path", "")
                name = getattr(entity, "name", "")

                if file_path:
                    # Normalize to forward-slash, relative path
                    norm = self._normalize_path(file_path)
                    self._file_index[norm] = eid

                if "function" in etype.lower() or "method" in etype.lower():
                    self._function_index.setdefault(name, []).append(eid)
                elif "class" in etype.lower():
                    self._class_index.setdefault(name, []).append(eid)
                elif "module" in etype.lower() or "file" in etype.lower():
                    if name:
                        self._module_index[name] = eid

        except Exception as exc:
            logger.debug("RuntimeCodeMapper._build_indexes error: %s", exc)

    def _normalize_path(self, path: str) -> str:
        """Normalize to a consistent relative path string."""
        p = Path(path)
        if self._project_root:
            try:
                p = p.relative_to(self._project_root)
            except ValueError:
                pass
        return str(p).replace("\\", "/")

    # ── Main mapping entry point ──────────────────────────────────────

    def map_event(self, event: NormalizedEvent) -> NormalizedEvent:
        """Attempt to map a NormalizedEvent to code entities.

        Mutates the event in-place (code_entity_id, code_mapping_confidence,
        related_file, related_function, freshness when not instrumented).
        Returns the same event.
        """
        # Already mapped with high confidence — skip
        if event.code_mapping_confidence >= 0.9:
            return event

        # Strategy 1: exact file + function from traceback
        if event.related_file and event.related_function:
            eid, conf = self._map_file_and_function(event.related_file, event.related_function)
            if eid:
                event.code_entity_id = eid
                event.code_mapping_confidence = conf
                return event

        # Strategy 2: file only
        if event.related_file:
            eid, conf = self._map_file_only(event.related_file)
            if eid:
                event.code_entity_id = eid
                event.code_mapping_confidence = conf
                return event

        # Strategy 3: error type → class name
        if event.error_type:
            eid, conf = self._map_error_type(event.error_type)
            if eid:
                event.code_entity_id = eid
                event.code_mapping_confidence = conf
                return event

        # Strategy 4: source component → module
        if event.source or event.service_name:
            eid, conf = self._map_source_name(event.source or event.service_name)
            if eid:
                event.code_entity_id = eid
                event.code_mapping_confidence = conf
                return event

        # No mapping possible
        if not event.code_entity_id:
            event.code_mapping_confidence = 0.0
            if event.freshness == ObservationFreshness.LIVE:
                event.freshness = ObservationFreshness.NOT_INSTRUMENTED

        return event

    def map_events(self, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        """Map a batch of events.  Returns the same list."""
        for ev in events:
            self.map_event(ev)
        return events

    # ── Mapping strategies ────────────────────────────────────────────

    def _map_file_and_function(self, file_path: str, function: str) -> tuple[str, float]:
        """Map using both file and function name."""
        norm = self._normalize_path(file_path)
        file_eid = self._file_index.get(norm, "")
        fn_eids = self._function_index.get(function, [])

        if file_eid and fn_eids:
            # Find a function entity in the same file
            for fn_eid in fn_eids:
                if norm in fn_eid or fn_eid.startswith(norm.replace("/", ":")):
                    return fn_eid, 0.95
            # Function found but in different file — lower confidence
            if fn_eids:
                return fn_eids[0], 0.70
        elif file_eid:
            return file_eid, 0.75
        elif fn_eids:
            return fn_eids[0], 0.60

        # Path not in index — try fuzzy file basename match
        basename = Path(file_path).name
        for indexed_path, eid in self._file_index.items():
            if indexed_path.endswith(basename):
                fn_eids_local = self._function_index.get(function, [])
                if fn_eids_local:
                    return fn_eids_local[0], 0.55
                return eid, 0.50

        return "", 0.0

    def _map_file_only(self, file_path: str) -> tuple[str, float]:
        norm = self._normalize_path(file_path)
        eid = self._file_index.get(norm, "")
        if eid:
            return eid, 0.80

        # Fuzzy basename
        basename = Path(file_path).name
        for indexed_path, eid in self._file_index.items():
            if indexed_path.endswith(basename):
                return eid, 0.60

        return "", 0.0

    def _map_error_type(self, error_type: str) -> tuple[str, float]:
        """Match error class name against indexed class entities."""
        # Strip module prefix: "sqlalchemy.exc.OperationalError" → "OperationalError"
        base_name = error_type.split(".")[-1]
        eids = self._class_index.get(base_name, [])
        if eids:
            return eids[0], 0.50  # low confidence — many classes can share a name
        return "", 0.0

    def _map_source_name(self, source: str) -> tuple[str, float]:
        """Match event source against module names."""
        # Try exact
        eid = self._module_index.get(source, "")
        if eid:
            return eid, 0.55

        # Try last component
        parts = source.replace("/", ".").replace("\\", ".").split(".")
        for part in reversed(parts):
            eid = self._module_index.get(part, "")
            if eid:
                return eid, 0.40

        return "", 0.0
