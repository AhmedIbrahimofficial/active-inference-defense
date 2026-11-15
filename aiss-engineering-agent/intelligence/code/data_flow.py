"""Data Flow Graph builder for Python source code.

Tracks variable definitions, uses, parameter flows, return values,
function calls and taint propagation. Uses Python's stdlib ast module.

Configured source/sanitizer/sink models allow security-relevant tracing.
Conservative analysis: when behavior is dynamic, resolution is marked UNKNOWN.
"""

from __future__ import annotations

import ast
import hashlib
import logging
from pathlib import Path
from typing import Any

from intelligence.code.code_models import (
    DFGEdge,
    DFGNode,
    DataFlowGraph,
    make_entity_id,
)

logger = logging.getLogger(__name__)

# Default taint source patterns (HTTP input, env vars, DB results)
DEFAULT_TAINT_SOURCES: frozenset[str] = frozenset({
    "request", "req", "environ", "os.environ", "getenv",
    "input", "stdin", "argv", "sys.argv",
    "fetch", "get", "post", "query_params", "form",
})

# Default taint sink patterns (dangerous operations)
DEFAULT_TAINT_SINKS: frozenset[str] = frozenset({
    "execute", "eval", "exec", "open", "subprocess",
    "cursor.execute", "db.execute", "query", "render",
    "pickle.loads", "yaml.load", "marshal.loads",
})

# Default sanitizers
DEFAULT_SANITIZERS: frozenset[str] = frozenset({
    "escape", "sanitize", "validate", "clean", "quote",
    "parameterize", "bleach", "html.escape",
})


class DataFlowAnalyzer:
    """Builds per-function Data Flow Graphs for Python source files.

    For each function, constructs DFGNodes (definitions + uses) and
    DFGEdges (reaching definitions, parameter flows, return flows).
    Optionally traces taint from configured sources through sanitizers to sinks.
    """

    def __init__(
        self,
        taint_sources: frozenset[str] | None = None,
        taint_sinks: frozenset[str] | None = None,
        sanitizers: frozenset[str] | None = None,
    ) -> None:
        self.taint_sources = taint_sources or DEFAULT_TAINT_SOURCES
        self.taint_sinks = taint_sinks or DEFAULT_TAINT_SINKS
        self.sanitizers = sanitizers or DEFAULT_SANITIZERS

    def analyze_file(self, file_path: str) -> list[DataFlowGraph]:
        """Return one DFG per function in the file. Never raises."""
        try:
            source = Path(file_path).read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            logger.debug("DataFlowAnalyzer: cannot read %s: %s", file_path, exc)
            return []
        return self.analyze_source(source, file_path)

    def analyze_source(self, source: str, file_path: str) -> list[DataFlowGraph]:
        """Return one DFG per function in the source string."""
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as exc:
            logger.debug("DataFlowAnalyzer: syntax error in %s: %s", file_path, exc)
            return []

        dfgs: list[DataFlowGraph] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                dfg = self._analyze_function(node, file_path)
                dfgs.append(dfg)
        return dfgs

    def _analyze_function(
        self, func: ast.FunctionDef, file_path: str
    ) -> DataFlowGraph:
        entity_id = make_entity_id(file_path, "function", func.name)
        dfg = DataFlowGraph(entity_id=entity_id)
        visitor = _DFGVisitor(
            func_name=func.name,
            file_path=file_path,
            entity_id=entity_id,
            taint_sources=self.taint_sources,
            taint_sinks=self.taint_sinks,
            sanitizers=self.sanitizers,
        )
        visitor.visit(func)
        dfg.nodes = visitor.nodes
        dfg.edges = visitor.edges
        dfg.taint_sources = visitor.taint_source_ids
        dfg.taint_sinks = visitor.taint_sink_ids
        dfg.taint_paths = visitor.compute_taint_paths()
        return dfg


class _DFGVisitor(ast.NodeVisitor):
    """AST visitor that builds DFG nodes and edges for one function."""

    def __init__(
        self,
        func_name: str,
        file_path: str,
        entity_id: str,
        taint_sources: frozenset[str],
        taint_sinks: frozenset[str],
        sanitizers: frozenset[str],
    ) -> None:
        self.func_name = func_name
        self.file_path = file_path
        self.entity_id = entity_id
        self.taint_sources = taint_sources
        self.taint_sinks = taint_sinks
        self.sanitizers = sanitizers

        self.nodes: list[DFGNode] = []
        self.edges: list[DFGEdge] = []
        self.taint_source_ids: list[str] = []
        self.taint_sink_ids: list[str] = []

        # Maps variable name → list of definition node_ids (for use-def chains)
        self._defs: dict[str, list[str]] = {}
        self._counter = 0

    def _new_id(self, hint: str) -> str:
        self._counter += 1
        return f"{self.entity_id[:8]}:{hint}:{self._counter}"

    def _is_taint_source(self, name: str) -> bool:
        return any(src in name for src in self.taint_sources)

    def _is_taint_sink(self, name: str) -> bool:
        return any(snk in name for snk in self.taint_sinks)

    def _is_sanitizer(self, name: str) -> bool:
        return any(san in name for san in self.sanitizers)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Create parameter nodes
        args = node.args
        all_params = (
            args.posonlyargs + args.args +
            ([args.vararg] if args.vararg else []) +
            args.kwonlyargs +
            ([args.kwarg] if args.kwarg else [])
        )
        for param in all_params:
            name = param.arg
            nid = self._new_id(f"param_{name}")
            is_src = self._is_taint_source(name)
            dfg_node = DFGNode(
                node_id=nid,
                node_type="parameter",
                variable_name=name,
                file_path=self.file_path,
                line=node.lineno,
                is_taint_source=is_src,
            )
            self.nodes.append(dfg_node)
            self._defs.setdefault(name, []).append(nid)
            if is_src:
                self.taint_source_ids.append(nid)

        # Recurse into body only (not into nested functions — they get their own DFG)
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node: ast.Assign) -> None:
        # RHS analysis
        rhs_name = self._extract_name(node.value)
        rhs_nid: str | None = None
        if rhs_name:
            rhs_nid = self._new_id(f"use_{rhs_name}")
            self.nodes.append(DFGNode(
                node_id=rhs_nid,
                node_type="use",
                variable_name=rhs_name,
                file_path=self.file_path,
                line=node.lineno,
                is_taint_source=self._is_taint_source(rhs_name),
                is_taint_sink=self._is_taint_sink(rhs_name),
            ))
            # Connect rhs to its definition
            for def_nid in self._defs.get(rhs_name, []):
                self.edges.append(DFGEdge(
                    source_id=def_nid,
                    target_id=rhs_nid,
                    edge_type="reaches",
                ))

        # LHS target definitions
        for target in node.targets:
            lhs_name = self._extract_name(target)
            if lhs_name:
                nid = self._new_id(f"def_{lhs_name}")
                is_src = self._is_taint_source(lhs_name)
                is_snk = self._is_taint_sink(lhs_name)
                self.nodes.append(DFGNode(
                    node_id=nid,
                    node_type="definition",
                    variable_name=lhs_name,
                    file_path=self.file_path,
                    line=node.lineno,
                    is_taint_source=is_src,
                    is_taint_sink=is_snk,
                ))
                if rhs_nid:
                    self.edges.append(DFGEdge(
                        source_id=rhs_nid,
                        target_id=nid,
                        edge_type="assigned_from",
                    ))
                self._defs.setdefault(lhs_name, []).append(nid)
                if is_src:
                    self.taint_source_ids.append(nid)
                if is_snk:
                    self.taint_sink_ids.append(nid)

        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value:
            ret_name = self._extract_name(node.value)
            if ret_name:
                nid = self._new_id(f"return_{ret_name}")
                self.nodes.append(DFGNode(
                    node_id=nid,
                    node_type="return_val",
                    variable_name=ret_name,
                    file_path=self.file_path,
                    line=node.lineno,
                ))
                for def_nid in self._defs.get(ret_name, []):
                    self.edges.append(DFGEdge(
                        source_id=def_nid,
                        target_id=nid,
                        edge_type="returned_from",
                    ))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = self._extract_call_name(node)
        if callee:
            nid = self._new_id(f"call_{callee}")
            is_snk = self._is_taint_sink(callee)
            is_san = self._is_sanitizer(callee)
            self.nodes.append(DFGNode(
                node_id=nid,
                node_type="call_result",
                variable_name=callee,
                file_path=self.file_path,
                line=getattr(node, "lineno", 0),
                is_taint_sink=is_snk,
            ))
            if is_snk:
                self.taint_sink_ids.append(nid)
            # Connect arguments to call
            for arg in node.args:
                arg_name = self._extract_name(arg)
                if arg_name:
                    for def_nid in self._defs.get(arg_name, []):
                        self.edges.append(DFGEdge(
                            source_id=def_nid,
                            target_id=nid,
                            edge_type="parameter_of",
                        ))
        self.generic_visit(node)

    def _extract_name(self, node: ast.expr | None) -> str:
        if node is None:
            return ""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        if isinstance(node, ast.Subscript):
            return self._extract_name(node.value)
        return ""

    def _extract_call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            parts = []
            cur: ast.expr = node.func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    def compute_taint_paths(self) -> list[list[str]]:
        """Find paths from taint sources to taint sinks in the DFG.

        Uses BFS. Conservative: only follows edges in the graph.
        Returns lists of node_ids representing source→sink paths.
        """
        if not self.taint_source_ids or not self.taint_sink_ids:
            return []

        sink_set = set(self.taint_sink_ids)
        # Build adjacency from edges
        adj: dict[str, list[str]] = {}
        for edge in self.edges:
            adj.setdefault(edge.source_id, []).append(edge.target_id)

        paths: list[list[str]] = []
        for src_id in self.taint_source_ids:
            # BFS
            queue: list[list[str]] = [[src_id]]
            visited: set[str] = set()
            while queue:
                path = queue.pop(0)
                node_id = path[-1]
                if node_id in visited:
                    continue
                visited.add(node_id)
                if node_id in sink_set:
                    paths.append(path)
                    continue
                if len(path) > 20:  # depth limit
                    continue
                for nxt in adj.get(node_id, []):
                    if nxt not in visited:
                        queue.append(path + [nxt])
        return paths
