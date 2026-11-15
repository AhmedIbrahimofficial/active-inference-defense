"""Typed intermediate representations for the Code Intelligence Engine.

Entity IDs are stable hashes — never line numbers.
Source locations carry line/column separately from identity.
Every claim carries a confidence level.
"""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AnalysisConfidence(str, Enum):
    HIGH = "high"        # Definitely resolved (e.g. direct name binding)
    MEDIUM = "medium"    # Probably resolved (e.g. single import alias)
    LOW = "low"          # Possibly resolved (e.g. partial match)
    UNKNOWN = "unknown"  # Dynamic dispatch / unresolvable statically


class SourceLocation(BaseModel):
    """Precise source span. NOT used as an identity — IDs are content-based."""
    file_path: str
    start_line: int = 0
    end_line: int = 0
    start_col: int = 0
    end_col: int = 0
    content_hash: str = ""   # SHA-256 of the extracted source span

    def to_display(self) -> str:
        return f"{self.file_path}:{self.start_line}:{self.start_col}"


def make_entity_id(file_path: str, entity_type: str, qualified_name: str) -> str:
    """Stable 16-char entity ID.

    Derived from (file_path, entity_type, qualified_name) so the same
    function always gets the same ID regardless of line-number changes.
    """
    key = f"{file_path}::{entity_type}::{qualified_name}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class CodeEntity(BaseModel):
    """A structural element extracted from source code."""

    entity_id: str            # make_entity_id(file_path, entity_type, qualified_name)
    entity_type: str          # file|module|class|function|method|variable|import|route|component
    qualified_name: str       # e.g. "mymodule.MyClass.my_method"
    name: str
    file_path: str
    language: str
    location: SourceLocation
    parameters: list[str] = Field(default_factory=list)
    return_type: str = ""
    decorators: list[str] = Field(default_factory=list)
    docstring: str = ""
    is_exported: bool = False
    is_async: bool = False
    parent_id: str = ""       # entity_id of containing class/module/function
    attributes: dict[str, Any] = Field(default_factory=dict)


class ResolutionClass(str, Enum):
    """Classification of a call target's resolution status.

    Unresolved references must never be treated as actual functions
    or verified entities in the dependency graph.
    """
    RESOLVED = "resolved"                    # Actual code entity exists and is identified
    UNRESOLVED_REFERENCE = "unresolved_ref"  # Reference exists, target unknown
    EXTERNAL_SYMBOL = "external_symbol"      # Third-party / stdlib dependency
    DYNAMIC_TARGET = "dynamic_target"        # Runtime resolution required


class CallRelationship(BaseModel):
    """A directed call from one entity to another."""

    caller_id: str
    callee_name: str            # raw name as written in source
    callee_id: str = ""         # resolved entity_id; empty when unresolved
    call_site: SourceLocation = Field(default_factory=lambda: SourceLocation(file_path=""))
    invocation_type: str = "direct"  # direct|method|callback|dynamic|async_await
    resolution: AnalysisConfidence = AnalysisConfidence.UNKNOWN
    resolution_class: ResolutionClass = ResolutionClass.UNRESOLVED_REFERENCE
    argument_count: int = 0


class CFGBlock(BaseModel):
    """A basic block in a Control Flow Graph."""

    block_id: str
    block_type: str             # entry|exit|basic|branch_true|branch_false|loop_header|
                                # loop_body|try_body|except_handler|finally_body|async_suspend
    start_line: int = 0
    end_line: int = 0
    successors: list[str] = Field(default_factory=list)   # block_ids
    predecessors: list[str] = Field(default_factory=list)
    statement_count: int = 0


class ControlFlowGraph(BaseModel):
    """CFG for a single function or method."""

    entity_id: str              # the function/method this CFG belongs to
    blocks: list[CFGBlock] = Field(default_factory=list)
    entry_block_id: str = ""
    exit_block_ids: list[str] = Field(default_factory=list)
    has_unreachable: bool = False
    exception_paths: list[str] = Field(default_factory=list)  # block_ids that raise

    def block_count(self) -> int:
        return len(self.blocks)


class DFGNode(BaseModel):
    """A node in a Data Flow Graph."""

    node_id: str
    node_type: str              # definition|use|parameter|return_val|call_result|attr_access
    variable_name: str
    file_path: str
    line: int = 0
    is_taint_source: bool = False
    is_taint_sink: bool = False


class DFGEdge(BaseModel):
    """A directed data-flow edge."""

    source_id: str
    target_id: str
    edge_type: str              # reaches|flows_to|parameter_of|returned_from|assigned_from


class DataFlowGraph(BaseModel):
    """Data flow graph for a single function."""

    entity_id: str
    nodes: list[DFGNode] = Field(default_factory=list)
    edges: list[DFGEdge] = Field(default_factory=list)
    taint_sources: list[str] = Field(default_factory=list)   # node_ids
    taint_sinks: list[str] = Field(default_factory=list)      # node_ids
    taint_paths: list[list[str]] = Field(default_factory=list)  # paths source→sink


class SemanticDescription(BaseModel):
    """Inferred semantic description of a code entity."""

    entity_id: str
    inferred_purpose: str = ""
    confidence: AnalysisConfidence = AnalysisConfidence.UNKNOWN
    inference_method: str = ""   # "docstring"|"name_analysis"|"decorator"|"combined"
    supporting_evidence: list[str] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)


class CodeIntelligenceSnapshot(BaseModel):
    """Full code intelligence result for one source file."""

    file_path: str
    language: str
    entities: list[CodeEntity] = Field(default_factory=list)
    call_relationships: list[CallRelationship] = Field(default_factory=list)
    cfgs: list[ControlFlowGraph] = Field(default_factory=list)
    dfgs: list[DataFlowGraph] = Field(default_factory=list)
    semantics: list[SemanticDescription] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)
    analysis_duration_ms: int = 0
    # Language coverage for CFG/DFG — honest about what was analyzed
    cfg_coverage: str = "none"        # "full" | "structural_only" | "none"
    dfg_coverage: str = "none"        # "full" | "structural_only" | "none"
    cfg_limitation: str = ""          # human-readable explanation when coverage < full

    def entity_by_id(self, entity_id: str) -> CodeEntity | None:
        for e in self.entities:
            if e.entity_id == entity_id:
                return e
        return None

    def entities_of_type(self, entity_type: str) -> list[CodeEntity]:
        return [e for e in self.entities if e.entity_type == entity_type]
