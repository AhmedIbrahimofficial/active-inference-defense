"""Part 2 — Code Intelligence Engine.

Provides structural and behavioral understanding of source code:
call graphs, control flow graphs, data flow graphs, and semantic
descriptions. All analysis is offline, deterministic, and evidence-traced.
"""

from intelligence.code.code_models import (
    AnalysisConfidence,
    CallRelationship,
    CodeEntity,
    CodeIntelligenceSnapshot,
    ControlFlowGraph,
    DataFlowGraph,
    SemanticDescription,
    SourceLocation,
)
from intelligence.code.code_intelligence_engine import CodeIntelligenceEngine

__all__ = [
    "AnalysisConfidence",
    "CallRelationship",
    "CodeEntity",
    "CodeIntelligenceSnapshot",
    "ControlFlowGraph",
    "DataFlowGraph",
    "SemanticDescription",
    "SourceLocation",
    "CodeIntelligenceEngine",
]
