"""CodeIntelligenceEngine — Part 2 facade.

Coordinates CodeParser, CallGraphBuilder, CFGBuilder, DataFlowAnalyzer,
SemanticAnalyzer into one pipeline. Accepts file paths or in-memory source.

Incremental: re-analyzes only changed files (by content hash).
Partial failure: errors in one file never abort analysis of others.
"""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path
from typing import Any

import networkx as nx

from intelligence.code.call_graph import CallGraphBuilder
from intelligence.code.cfg_builder import CFGBuilder
from intelligence.code.code_models import (
    CodeIntelligenceSnapshot,
    ControlFlowGraph,
    DataFlowGraph,
    make_entity_id,
)
from intelligence.code.code_parser import CodeParser
from intelligence.code.data_flow import DataFlowAnalyzer
from intelligence.code.semantic_analyzer import SemanticAnalyzer

logger = logging.getLogger(__name__)

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".ts": "typescript",
    ".tsx": "tsx",
}


class CodeIntelligenceEngine:
    """Full code intelligence pipeline for a set of source files.

    Usage:
        engine = CodeIntelligenceEngine()
        result = engine.analyze_files(["/path/a.py", "/path/b.ts"])
        print(result.entity_count, result.call_graph.number_of_nodes())
    """

    def __init__(self) -> None:
        self._parser = CodeParser()
        self._call_builder = CallGraphBuilder()
        self._cfg_builder = CFGBuilder()
        self._dfg_analyzer = DataFlowAnalyzer()
        self._semantic = SemanticAnalyzer()
        # Content-hash cache: file_path → (content_hash, snapshot)
        self._cache: dict[str, tuple[str, CodeIntelligenceSnapshot]] = {}

    def analyze_files(
        self, file_paths: list[str], incremental: bool = True
    ) -> "CodeIntelligenceResult":
        """Analyze a list of files and return a full CodeIntelligenceResult."""
        t0 = time.perf_counter()
        snapshots: list[CodeIntelligenceSnapshot] = []
        errors: dict[str, str] = {}

        for file_path in file_paths:
            try:
                snap = self._analyze_one(file_path, incremental)
                snapshots.append(snap)
            except Exception as exc:
                logger.debug("CodeIntelligenceEngine: error on %s: %s", file_path, exc)
                errors[file_path] = str(exc)

        # Build project-wide call graph
        project_call_graph = self._call_builder.build_project_call_graph(snapshots)

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return CodeIntelligenceResult(
            snapshots=snapshots,
            project_call_graph=project_call_graph,
            analysis_errors=errors,
            analysis_duration_ms=elapsed_ms,
        )

    def analyze_source(
        self, source: str, file_path: str, language: str
    ) -> CodeIntelligenceSnapshot:
        """Analyze in-memory source code (useful for tests and monitors)."""
        source_bytes = source.encode("utf-8", errors="replace")
        snap = CodeIntelligenceSnapshot(file_path=file_path, language=language)
        t0 = time.perf_counter()

        entities = self._parser.parse_source(source_bytes, file_path, language)
        snap.entities = entities

        calls = self._call_builder.build_from_snapshot(snap)
        snap.call_relationships = calls

        if language == "python":
            cfgs = self._build_python_cfgs(source, snap)
            snap.cfgs = cfgs
            dfgs = self._dfg_analyzer.analyze_source(source, file_path)
            snap.dfgs = dfgs
            snap.cfg_coverage = "full"
            snap.dfg_coverage = "full"
        else:
            snap.cfg_coverage = "structural_only"
            snap.dfg_coverage = "structural_only"
            snap.cfg_limitation = f"CFG/DFG not yet implemented for {language}"

        snap.semantics = self._semantic.analyze_entities(entities)
        snap.analysis_duration_ms = int((time.perf_counter() - t0) * 1000)
        return snap

    # ── Internal ───────────────────────────────────────────────────────

    def _analyze_one(
        self, file_path: str, incremental: bool
    ) -> CodeIntelligenceSnapshot:
        """Analyze one file, using cache when content hasn't changed."""
        lang = _EXT_TO_LANG.get(Path(file_path).suffix.lower(), "")
        if not lang:
            return CodeIntelligenceSnapshot(
                file_path=file_path,
                language="unknown",
                parse_errors=[f"Unsupported extension: {Path(file_path).suffix}"],
            )

        # Compute content hash
        try:
            content_hash = self._hash_file(file_path)
        except Exception:
            content_hash = ""

        # Cache hit
        if incremental and file_path in self._cache:
            cached_hash, cached_snap = self._cache[file_path]
            if cached_hash == content_hash:
                return cached_snap

        # Parse
        t0 = time.perf_counter()
        snap = self._parser.parse_file(file_path, lang)

        # Calls
        calls = self._call_builder.build_from_snapshot(snap)
        snap.call_relationships = calls

        # CFG + DFG — only Python has full implementation (uses stdlib ast)
        if lang == "python":
            try:
                source = Path(file_path).read_text(encoding="utf-8", errors="replace")
                cfgs = self._build_python_cfgs(source, snap)
                snap.cfgs = cfgs
                dfgs = self._dfg_analyzer.analyze_file(file_path)
                snap.dfgs = dfgs
                snap.cfg_coverage = "full"
                snap.dfg_coverage = "full"
            except Exception as exc:
                snap.parse_errors.append(f"CFG/DFG error: {exc}")
                snap.cfg_coverage = "none"
                snap.dfg_coverage = "none"
        else:
            # JS/TS/TSX: structural parsing only — CFG/DFG not yet implemented
            # for these languages. This is a known limitation.
            snap.cfg_coverage = "structural_only"
            snap.dfg_coverage = "structural_only"
            snap.cfg_limitation = (
                f"CFG/DFG construction not yet implemented for {lang}. "
                f"Structural parsing (entities, calls, semantics) is available. "
                f"Control flow and data flow analysis requires Python's ast module "
                f"or a language-specific CFG builder. Currently only Python is supported."
            )

        # Semantics
        snap.semantics = self._semantic.analyze_entities(snap.entities)
        snap.analysis_duration_ms = int((time.perf_counter() - t0) * 1000)

        if content_hash:
            self._cache[file_path] = (content_hash, snap)
        return snap

    def _build_python_cfgs(
        self, source: str, snap: CodeIntelligenceSnapshot
    ) -> list[ControlFlowGraph]:
        """Build CFGs for every Python function in the snapshot."""
        cfgs: list[ControlFlowGraph] = []
        for entity in snap.entities:
            if entity.entity_type not in ("function", "method"):
                continue
            try:
                cfg = self._cfg_builder.build_function_cfg(
                    source, entity.name, entity_id=entity.entity_id
                )
                cfgs.append(cfg)
            except Exception as exc:
                logger.debug("CFG error for %s: %s", entity.qualified_name, exc)
        return cfgs

    @staticmethod
    def _hash_file(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()[:16]


class CodeIntelligenceResult:
    """Full code intelligence result for a set of files."""

    def __init__(
        self,
        snapshots: list[CodeIntelligenceSnapshot],
        project_call_graph: nx.DiGraph,
        analysis_errors: dict[str, str],
        analysis_duration_ms: int,
    ) -> None:
        self.snapshots = snapshots
        self.project_call_graph = project_call_graph
        self.analysis_errors = analysis_errors
        self.analysis_duration_ms = analysis_duration_ms

    @property
    def entity_count(self) -> int:
        return sum(len(s.entities) for s in self.snapshots)

    @property
    def file_count(self) -> int:
        return len(self.snapshots)

    @property
    def error_count(self) -> int:
        return len(self.analysis_errors)

    @property
    def call_edge_count(self) -> int:
        return self.project_call_graph.number_of_edges()

    def entities_of_type(self, entity_type: str) -> list[Any]:
        result = []
        for s in self.snapshots:
            result.extend(s.entities_of_type(entity_type))
        return result

    def to_summary(self) -> dict[str, Any]:
        return {
            "file_count": self.file_count,
            "entity_count": self.entity_count,
            "call_edges": self.call_edge_count,
            "parse_errors": sum(len(s.parse_errors) for s in self.snapshots),
            "analysis_errors": self.error_count,
            "duration_ms": self.analysis_duration_ms,
        }
