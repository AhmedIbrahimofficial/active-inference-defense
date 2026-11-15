"""Typed models for Part 4 — Dependency & Impact Intelligence."""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class NodeType(str, Enum):
    REPOSITORY = "repository"
    DIRECTORY = "directory"
    FILE = "file"
    MODULE = "module"
    CLASS = "class"
    FUNCTION = "function"
    METHOD = "method"
    VARIABLE = "variable"
    API_ROUTE = "api_route"
    SERVER_FUNCTION = "server_function"
    TEST = "test"
    DATABASE_TABLE = "database_table"
    MIGRATION = "migration"
    CONFIGURATION = "configuration"
    EXTERNAL_PACKAGE = "external_package"
    RUNTIME_SERVICE = "runtime_service"


class EdgeType(str, Enum):
    IMPORTS = "imports"
    CALLS = "calls"
    DEFINES = "defines"
    REFERENCES = "references"
    INHERITS = "inherits"
    IMPLEMENTS = "implements"
    READS = "reads"
    WRITES = "writes"
    EXPOSES = "exposes"
    HANDLES = "handles"
    TESTS = "tests"
    DEPENDS_ON = "depends_on"
    CONFIGURES = "configures"
    MIGRATES = "migrates"
    PRODUCES = "produces"
    CONSUMES = "consumes"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NEGLIGIBLE = "negligible"


class ImpactPath(BaseModel):
    """A traced path from a changed entity to an impacted entity."""
    path_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    source_entity_id: str
    target_entity_id: str
    path_nodes: list[str] = Field(default_factory=list)   # entity_ids
    path_edges: list[str] = Field(default_factory=list)   # edge types
    path_length: int = 0
    is_direct: bool = False
    confidence: float = 1.0
    reasoning: str = ""


class ChangeImpactReport(BaseModel):
    """Full impact analysis for a set of changed entities."""
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    changed_entities: list[str] = Field(default_factory=list)
    direct_dependents: list[str] = Field(default_factory=list)
    transitive_dependents: list[str] = Field(default_factory=list)
    affected_apis: list[str] = Field(default_factory=list)
    affected_routes: list[str] = Field(default_factory=list)
    affected_tests: list[str] = Field(default_factory=list)
    affected_db_ops: list[str] = Field(default_factory=list)
    impact_paths: list[ImpactPath] = Field(default_factory=list)
    impact_radius: int = 0           # total affected entities
    max_depth: int = 0               # longest dependency path


class TestSelectionPlan(BaseModel):
    """Prioritized test selection for a change."""
    plan_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    changed_entities: list[str] = Field(default_factory=list)
    directly_related_tests: list[str] = Field(default_factory=list)
    covering_tests: list[str] = Field(default_factory=list)   # cover changed functions
    downstream_tests: list[str] = Field(default_factory=list)
    integration_tests: list[str] = Field(default_factory=list)
    all_selected: list[str] = Field(default_factory=list)
    selection_reasoning: list[str] = Field(default_factory=list)
    coverage_completeness: str = "partial"  # always honest


class ChangeRiskFactor(BaseModel):
    factor: str
    description: str
    weight: float = 1.0
    value: Any = None


class ChangeRiskReport(BaseModel):
    """Risk assessment for a set of changes."""
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    changed_entities: list[str] = Field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    risk_score: float = 0.5           # 0-1
    risk_factors: list[ChangeRiskFactor] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    impact_paths: list[ImpactPath] = Field(default_factory=list)
    confidence: float = 0.5


class GraphVersion(BaseModel):
    """Version metadata for the dependency graph."""
    version_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    node_count: int = 0
    edge_count: int = 0
    created_at: str = ""
    source_revision: str = ""
    is_incremental: bool = False
    files_included: int = 0
