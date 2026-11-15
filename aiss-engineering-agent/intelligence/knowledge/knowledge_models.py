"""Knowledge graph entity and relationship models.

Represents engineering knowledge as typed nodes and edges.
All entities are Pydantic models for validation and serialisation.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ── Entity types ───────────────────────────────────────────────────────────


class EntityType(str, Enum):
    PROJECT = "project"
    MODULE = "module"
    FILE = "file"
    FUNCTION = "function"
    CLASS = "class"
    ROUTE = "route"
    TEST = "test"
    DEPENDENCY = "dependency"
    RUNTIME_EVENT = "runtime_event"
    INCIDENT = "incident"
    EVIDENCE = "evidence"


# ── Relationship types ─────────────────────────────────────────────────────


class RelationType(str, Enum):
    IMPORTS = "imports"
    CALLS = "calls"
    DEPENDS_ON = "depends_on"
    IMPLEMENTS = "implements"
    TESTED_BY = "tested_by"
    AFFECTED_BY = "affected_by"
    OCCURRED_IN = "occurred_in"
    CONTAINS = "contains"
    INHERITS_FROM = "inherits_from"


# ── Entity model ───────────────────────────────────────────────────────────


class KnowledgeEntity(BaseModel):
    """A node in the knowledge graph."""

    entity_id: str                          # Unique within the graph
    entity_type: EntityType
    name: str
    file_path: str = ""
    language: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)

    def node_key(self) -> str:
        """Canonical key used as NetworkX node ID."""
        return self.entity_id


# ── Relationship model ─────────────────────────────────────────────────────


class KnowledgeRelation(BaseModel):
    """A directed edge in the knowledge graph."""

    source_id: str
    target_id: str
    relation_type: RelationType
    weight: float = 1.0
    attributes: dict[str, Any] = Field(default_factory=dict)


# ── Snapshot ───────────────────────────────────────────────────────────────


class KnowledgeSnapshot(BaseModel):
    """A lightweight snapshot of the knowledge graph state."""

    node_count: int = 0
    edge_count: int = 0
    entity_type_counts: dict[str, int] = Field(default_factory=dict)
    relation_type_counts: dict[str, int] = Field(default_factory=dict)
    has_cycles: bool = False
    validation_errors: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()
