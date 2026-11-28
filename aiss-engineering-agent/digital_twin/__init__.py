"""AISS Digital Twin — Module 1 / 1.1

Module 1.0 — System Digital Twin (static discovery + graph + events)
Module 1.1 — Live Incremental Digital Twin Engine
  Gap 1: Watcher integration (watchfiles → patch())
  Gap 2: Incremental graph updates (file-level re-parse)
  Gap 3: Graph persistence (SQLite save/load; cold-start recovery)
  Gap 4: JS/TS registry integration (tree-sitter FeatureDiscovery)

Public surface:
  DigitalTwinService  — main coordinator (discover, patch, watch, query)
  TwinConfig          — safe path boundaries + scan settings
  resolve_safe_path   — path traversal guard
  GraphPersistence    — SQLite save/load for graph + fingerprints
  TwinWatcher         — watchfiles background thread
  IncrementalUpdater  — file-level graph patch
  PatchResult         — result of one incremental patch
  Component / Relationship / TwinEvent / Evidence — data models
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from digital_twin.change_tracker import ChangeTracker, ChangeSet
from digital_twin.config import TwinConfig, resolve_safe_path
from digital_twin.event_store import EventStore
from digital_twin.graph_engine import DigitalTwinGraph
from digital_twin.incremental import IncrementalUpdater, PatchResult
from digital_twin.models import (
    Component,
    ComponentSummary,
    ComponentType,
    DiscoveryState,
    DiscoveryStatus,
    Evidence,
    HealthState,
    RelationType,
    Relationship,
    RuntimeState,
    SearchResult,
    TwinEvent,
    VerificationState,
)
from digital_twin.persistence import GraphPersistence
from digital_twin.service import DigitalTwinService, get_service
from digital_twin.watcher import TwinWatcher

# Preserve Module 10's sibling module API without yielding the package namespace.
_legacy_spec = importlib.util.spec_from_file_location(
    "digital_twin._legacy", Path(__file__).resolve().parent.parent / "digital_twin.py"
)
_legacy = importlib.util.module_from_spec(_legacy_spec)
sys.modules[_legacy_spec.name] = _legacy
_legacy_spec.loader.exec_module(_legacy)

_MODULE_AGENT_INVENTORY = _legacy._MODULE_AGENT_INVENTORY
_MODULE_AGENT_INVENTORY_TS = _legacy._MODULE_AGENT_INVENTORY_TS
_MODULE_AGENT_INVENTORY_TTL = _legacy._MODULE_AGENT_INVENTORY_TTL

for _name in (
    "AISS_MODULES",
    "TwinFreshness",
    "SystemNode",
    "SystemEdge",
    "ComponentState",
    "TwinRuntimeEvent",
    "FileChangeEvent",
    "ModuleStatus",
    "EngineeringIncidentSummary",
    "RepairActivitySummary",
    "SystemSnapshot",
):
    globals()[_name] = getattr(_legacy, _name)


class DigitalTwinBuilder(_legacy.DigitalTwinBuilder):
    def _get_agent_inventory(self) -> dict[str, Any]:
        global _MODULE_AGENT_INVENTORY, _MODULE_AGENT_INVENTORY_TS
        if _MODULE_AGENT_INVENTORY_TS <= 0:
            _legacy._MODULE_AGENT_INVENTORY = None
            _legacy._MODULE_AGENT_INVENTORY_TS = 0.0
        inventory = super()._get_agent_inventory()
        _MODULE_AGENT_INVENTORY = _legacy._MODULE_AGENT_INVENTORY
        _MODULE_AGENT_INVENTORY_TS = _legacy._MODULE_AGENT_INVENTORY_TS
        return inventory

__all__ = [
    # Service
    "DigitalTwinService",
    "get_service",
    # Watcher
    "TwinWatcher",
    # Incremental
    "IncrementalUpdater",
    "PatchResult",
    # Persistence
    "GraphPersistence",
    # Config
    "TwinConfig",
    "resolve_safe_path",
    # Graph
    "DigitalTwinGraph",
    # Change tracking
    "ChangeTracker",
    "ChangeSet",
    # Event store
    "EventStore",
    # Models
    "Component",
    "ComponentSummary",
    "ComponentType",
    "DiscoveryState",
    "DiscoveryStatus",
    "Evidence",
    "HealthState",
    "RelationType",
    "Relationship",
    "RuntimeState",
    "SearchResult",
    "TwinEvent",
    "VerificationState",
    # Module 10 compatibility
    "AISS_MODULES",
    "TwinFreshness",
    "SystemNode",
    "SystemEdge",
    "ComponentState",
    "TwinRuntimeEvent",
    "FileChangeEvent",
    "ModuleStatus",
    "EngineeringIncidentSummary",
    "RepairActivitySummary",
    "SystemSnapshot",
    "DigitalTwinBuilder",
]
