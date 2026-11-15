"""Call graph construction from parsed code entities and AST call sites.

Builds a directed call graph (caller → callee) for each file and
across the whole project. Unresolved callees are recorded explicitly
with AnalysisConfidence.UNKNOWN rather than dropped.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path
from typing import Any

import networkx as nx

from intelligence.code.code_models import (
    AnalysisConfidence,
    CallRelationship,
    CodeEntity,
    CodeIntelligenceSnapshot,
    ResolutionClass,
    SourceLocation,
    make_entity_id,
)

logger = logging.getLogger(__name__)

# Known stdlib / third-party module names that should be classified as external
_EXTERNAL_MODULES: frozenset[str] = frozenset({
    # Python stdlib
    "os", "sys", "pathlib", "json", "csv", "sqlite3", "hashlib", "hmac",
    "logging", "re", "ast", "io", "time", "datetime", "uuid", "enum",
    "collections", "functools", "itertools", "typing", "dataclasses",
    "subprocess", "threading", "queue", "asyncio", "socket", "http",
    "urllib", "email", "html", "xml", "math", "random", "statistics",
    "unittest", "pytest", "importlib", "inspect", "traceback", "warnings",
    "contextlib", "abc", "copy", "pickle", "shutil", "tempfile",
    "configparser", "argparse", "getpass", "platform", "glob", "fnmatch",
    "textwrap", "string", "struct", "codecs", "unicodedata",
    # Common third-party
    "networkx", "pydantic", "fastapi", "uvicorn", "starlette",
    "numpy", "pandas", "scipy", "matplotlib", "sklearn",
    "requests", "httpx", "aiohttp", "flask", "django",
    "tree_sitter", "tree_sitter_python", "tree_sitter_javascript",
    "tree_sitter_typescript",
    # JS/TS globals and builtins
    "console", "Math", "JSON", "Object", "Array", "String", "Number",
    "Promise", "Date", "Map", "Set", "WeakMap", "WeakSet",
    "setTimeout", "setInterval", "clearTimeout", "clearInterval",
    "require", "module", "exports", "process", "Buffer",
    "fetch", "document", "window", "global", "globalThis",
    # Python builtins (called as direct Name, not Attribute)
    "print", "len", "str", "int", "float", "bool", "list", "dict", "set",
    "tuple", "range", "type", "isinstance", "issubclass", "hasattr",
    "getattr", "setattr", "delattr", "repr", "format", "open", "iter",
    "next", "enumerate", "zip", "sorted", "reversed", "min", "max",
    "sum", "abs", "round", "pow", "divmod", "any", "all", "map",
    "filter", "id", "hash", "dir", "vars", "globals", "locals",
    "breakpoint", "callable", "classmethod", "staticmethod", "property",
    "super", "object", "Exception", "ValueError", "TypeError",
    "KeyError", "IndexError", "AttributeError", "RuntimeError",
    "StopIteration", "NotImplementedError", "AssertionError",
})


class CallGraphBuilder:
    """Extracts call relationships and builds a project-wide call graph."""

    def build_from_snapshot(
        self, snapshot: CodeIntelligenceSnapshot
    ) -> list[CallRelationship]:
        """Extract call relationships from a file snapshot."""
        if snapshot.language == "python":
            return self._build_python_calls(snapshot)
        elif snapshot.language in ("javascript", "typescript", "tsx", "jsx"):
            return self._build_js_ts_calls(snapshot)
        return []

    def build_project_call_graph(
        self, snapshots: list[CodeIntelligenceSnapshot]
    ) -> nx.DiGraph:
        """Build a project-wide NetworkX call graph.

        Nodes: entity_ids.  Edges: caller→callee with metadata.
        Unresolved callees are classified and added as phantom nodes
        with explicit resolution_class — never treated as real entities.
        """
        G = nx.DiGraph()

        # Register all known entities as nodes first
        entity_by_name: dict[str, str] = {}  # name → entity_id
        for snap in snapshots:
            for entity in snap.entities:
                G.add_node(entity.entity_id, name=entity.name,
                           entity_type=entity.entity_type,
                           file_path=entity.file_path,
                           language=entity.language)
                entity_by_name[entity.name] = entity.entity_id
                entity_by_name[entity.qualified_name] = entity.entity_id

        # Add call edges
        for snap in snapshots:
            for call in snap.call_relationships:
                callee_id = call.callee_id
                # Try to resolve if not already resolved
                if not callee_id:
                    callee_id = entity_by_name.get(call.callee_name, "")

                if callee_id and G.has_node(callee_id):
                    G.add_edge(
                        call.caller_id, callee_id,
                        callee_name=call.callee_name,
                        resolution=call.resolution.value,
                        resolution_class=ResolutionClass.RESOLVED.value,
                        invocation_type=call.invocation_type,
                        line=call.call_site.start_line,
                    )
                else:
                    # Classify the unresolved target
                    res_class = self._classify_unresolved(call.callee_name)

                    # Phantom node — clearly marked, NOT treated as a real entity
                    phantom_id = f"{res_class.value}::{call.callee_name}"
                    if not G.has_node(phantom_id):
                        G.add_node(phantom_id, name=call.callee_name,
                                   entity_type=res_class.value,  # NOT "function"
                                   is_phantom=True,
                                   file_path="", language="unknown")
                    G.add_edge(
                        call.caller_id, phantom_id,
                        callee_name=call.callee_name,
                        resolution=AnalysisConfidence.UNKNOWN.value,
                        resolution_class=res_class.value,
                        invocation_type=call.invocation_type,
                        line=call.call_site.start_line,
                    )

        return G

    # ── Python call extraction ─────────────────────────────────────────

    @staticmethod
    def _classify_unresolved(callee_name: str) -> ResolutionClass:
        """Classify an unresolved call target.

        - EXTERNAL_SYMBOL: known stdlib or third-party module/function
        - DYNAMIC_TARGET: getattr, higher-order function, or chained call
        - UNRESOLVED_REFERENCE: a name that exists in source but wasn't found
        """
        if callee_name in _EXTERNAL_MODULES:
            return ResolutionClass.EXTERNAL_SYMBOL
        if callee_name.startswith("<") or "." in callee_name:
            # Chained calls or dynamic dispatch
            return ResolutionClass.DYNAMIC_TARGET
        if callee_name in ("getattr", "setattr", "hasattr", "eval", "exec",
                           "apply", "compile", "__import__"):
            return ResolutionClass.DYNAMIC_TARGET
        return ResolutionClass.UNRESOLVED_REFERENCE

    def _build_python_calls(
        self, snapshot: CodeIntelligenceSnapshot
    ) -> list[CallRelationship]:
        """Use Python ast module to find call_expression nodes."""
        try:
            path = Path(snapshot.file_path)
            if not path.exists():
                return []
            source = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

        try:
            tree = ast.parse(source, filename=snapshot.file_path)
        except SyntaxError as exc:
            logger.debug("ast.parse failed %s: %s", snapshot.file_path, exc)
            return []

        # Build entity lookup: qualified_name → entity_id
        entity_map: dict[str, str] = {}
        for e in snapshot.entities:
            if e.entity_type in ("function", "method", "class"):
                entity_map[e.name] = e.entity_id
                entity_map[e.qualified_name] = e.entity_id

        calls: list[CallRelationship] = []

        class CallVisitor(ast.NodeVisitor):
            """Visits each function/method definition and finds calls inside."""

            def __init__(self_v) -> None:
                self_v._current_entity_id: str = ""
                self_v._current_qname: str = ""
                self_v._scope_stack: list[tuple[str, str]] = []

            def visit_FunctionDef(self_v, node: ast.FunctionDef) -> None:
                parent_qname = self_v._current_qname
                qname = f"{parent_qname}.{node.name}" if parent_qname else node.name
                eid = entity_map.get(qname) or entity_map.get(node.name) or \
                      make_entity_id(snapshot.file_path, "function", qname)
                self_v._scope_stack.append((qname, eid))
                self_v._current_qname = qname
                self_v._current_entity_id = eid
                self_v.generic_visit(node)
                self_v._scope_stack.pop()
                if self_v._scope_stack:
                    self_v._current_qname, self_v._current_entity_id = \
                        self_v._scope_stack[-1]
                else:
                    self_v._current_qname = ""
                    self_v._current_entity_id = ""

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_ClassDef(self_v, node: ast.ClassDef) -> None:
                parent_qname = self_v._current_qname
                qname = f"{parent_qname}.{node.name}" if parent_qname else node.name
                eid = entity_map.get(qname) or entity_map.get(node.name) or \
                      make_entity_id(snapshot.file_path, "class", qname)
                self_v._scope_stack.append((qname, eid))
                self_v._current_qname = qname
                self_v._current_entity_id = eid
                self_v.generic_visit(node)
                self_v._scope_stack.pop()
                if self_v._scope_stack:
                    self_v._current_qname, self_v._current_entity_id = \
                        self_v._scope_stack[-1]
                else:
                    self_v._current_qname = ""
                    self_v._current_entity_id = ""

            def visit_Call(self_v, node: ast.Call) -> None:
                if not self_v._current_entity_id:
                    self_v.generic_visit(node)
                    return

                # Extract callee name
                callee_name = ""
                invocation_type = "direct"

                if isinstance(node.func, ast.Name):
                    callee_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    callee_name = node.func.attr
                    invocation_type = "method"
                elif isinstance(node.func, ast.Call):
                    invocation_type = "dynamic"
                    callee_name = "<chained_call>"

                if callee_name:
                    # Resolve callee
                    callee_id = entity_map.get(callee_name, "")
                    resolution = (
                        AnalysisConfidence.MEDIUM if callee_id
                        else AnalysisConfidence.UNKNOWN
                    )
                    # Detect async call (parent is Await)
                    for parent_node in ast.walk(tree):
                        if isinstance(parent_node, ast.Await):
                            if getattr(parent_node, "value", None) is node:
                                invocation_type = "async_await"
                                break

                    loc = SourceLocation(
                        file_path=snapshot.file_path,
                        start_line=getattr(node, "lineno", 0),
                        start_col=getattr(node, "col_offset", 0),
                    )
                    calls.append(CallRelationship(
                        caller_id=self_v._current_entity_id,
                        callee_name=callee_name,
                        callee_id=callee_id,
                        call_site=loc,
                        invocation_type=invocation_type,
                        resolution=resolution,
                        resolution_class=(
                            ResolutionClass.RESOLVED if callee_id
                            else CallGraphBuilder._classify_unresolved(callee_name)
                        ),
                        argument_count=len(node.args) + len(node.keywords),
                    ))

                self_v.generic_visit(node)

        visitor = CallVisitor()
        visitor.visit(tree)
        return calls

    # ── JS/TS call extraction via tree-sitter ──────────────────────────

    def _build_js_ts_calls(
        self, snapshot: CodeIntelligenceSnapshot
    ) -> list[CallRelationship]:
        """Extract call_expression nodes from JS/TS using tree-sitter."""
        try:
            import tree_sitter_javascript as tsjs
            import tree_sitter_typescript as tsts
            from tree_sitter import Language, Parser
        except ImportError:
            return []

        try:
            path = Path(snapshot.file_path)
            if not path.exists():
                return []
            source = path.read_bytes()
        except Exception:
            return []

        try:
            lang = snapshot.language
            if lang == "typescript":
                grammar = Language(tsts.language_typescript())
            elif lang == "tsx":
                grammar = Language(tsts.language_tsx())
            else:
                grammar = Language(tsjs.language())
            parser = Parser(grammar)
            tree = parser.parse(source)
        except Exception:
            return []

        entity_map: dict[str, str] = {
            e.name: e.entity_id for e in snapshot.entities
            if e.entity_type in ("function", "method", "class")
        }

        calls: list[CallRelationship] = []

        def _text(node: Any) -> str:
            return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

        def _find_enclosing_function(stack: list[Any]) -> str:
            """Find the entity_id of the innermost function on the scope stack."""
            for node in reversed(stack):
                if node.type in ("function_declaration", "arrow_function",
                                  "function", "method_definition"):
                    name_node = node.child_by_field_name("name")
                    if name_node:
                        name = _text(name_node)
                        return entity_map.get(name, make_entity_id(
                            snapshot.file_path, "function", name))
            return ""

        def _walk(node: Any, scope_stack: list[Any]) -> None:
            is_scope = node.type in ("function_declaration", "arrow_function",
                                      "function", "method_definition",
                                      "class_declaration")
            if is_scope:
                scope_stack = scope_stack + [node]

            if node.type == "call_expression":
                func_node = node.child_by_field_name("function")
                args_node = node.child_by_field_name("arguments")
                caller_id = _find_enclosing_function(scope_stack)
                if caller_id and func_node:
                    callee_name = _text(func_node).split("(")[0].split(".")[-1]
                    callee_id = entity_map.get(callee_name, "")
                    invocation_type = "method" if "." in _text(func_node) else "direct"
                    arg_count = sum(
                        1 for c in (args_node.children if args_node else [])
                        if c.type not in (",", "(", ")")
                    )
                    calls.append(CallRelationship(
                        caller_id=caller_id,
                        callee_name=callee_name,
                        callee_id=callee_id,
                        call_site=SourceLocation(
                            file_path=snapshot.file_path,
                            start_line=node.start_point[0] + 1,
                            start_col=node.start_point[1],
                        ),
                        invocation_type=invocation_type,
                        resolution=(AnalysisConfidence.MEDIUM if callee_id
                                     else AnalysisConfidence.UNKNOWN),
                        argument_count=arg_count,
                    ))

            for child in node.children:
                _walk(child, scope_stack)

        _walk(tree.root_node, [])
        return calls
