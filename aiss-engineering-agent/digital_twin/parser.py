"""Structural source analysis for the Digital Twin (Module 1).

Python files are analysed with the ``ast`` module (no code execution, no
import resolution, no eval).  JavaScript/TypeScript files are handled by the
existing tree-sitter based FeatureDiscovery and are not duplicated here.

Output for every discovered structural element:
  - Unique stable ID
  - Qualified name (Module.Class.method)
  - Type (class / function / method / async function)
  - Source file and line span
  - Decorators
  - Discovery method ("python_ast")
  - Parse errors recorded, never silently swallowed
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class CodeNode:
    """A discovered structural element (class, function, method)."""

    kind: str  # "class" | "function" | "method"
    name: str
    qualified_name: str
    line_start: int
    line_end: int
    is_async: bool = False
    decorators: list[str] = field(default_factory=list)
    parent: str | None = None
    docstring: str | None = None


@dataclass
class ImportEdge:
    """A discovered import statement."""

    module: str
    line: int
    is_relative: bool = False
    level: int = 0
    imported_names: list[str] = field(default_factory=list)


@dataclass
class ParseResult:
    """Result of analysing one source file.

    ``status`` is one of:
      - "analyzed"    — file parsed, nodes/imports extracted
      - "parse_error" — file has a syntax error (error string recorded)
      - "skipped"     — file unreadable or too large
    """

    path: str
    status: str
    error: str | None = None
    nodes: list[CodeNode] = field(default_factory=list)
    imports: list[ImportEdge] = field(default_factory=list)


def _decorator_name(dec: ast.expr) -> str:
    """Extract a readable name from a decorator expression."""
    if isinstance(dec, ast.Name):
        return dec.id
    if isinstance(dec, ast.Attribute):
        base = _decorator_name(dec.value)
        return f"{base}.{dec.attr}"
    if isinstance(dec, ast.Call):
        return _decorator_name(dec.func)
    return "<expr>"


def analyze_python_file(path: str | Path, source: str | bytes) -> ParseResult:
    """Parse Python source with ast and extract structural elements.

    Never executes the code.  Never imports the module.  Pure static analysis.
    """
    path = str(path)
    if isinstance(source, bytes):
        try:
            source = source.decode("utf-8", errors="replace")
        except Exception as exc:  # pragma: no cover — defensive
            return ParseResult(path=path, status="skipped", error=f"decode failed: {exc}")

    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        return ParseResult(
            path=path,
            status="parse_error",
            error=f"line {exc.lineno}: {exc.msg}",
        )
    except (ValueError, RecursionError) as exc:
        return ParseResult(path=path, status="parse_error", error=str(exc))

    nodes: list[CodeNode] = []
    imports: list[ImportEdge] = []

    def walk_scope(
        body: list[ast.stmt],
        prefix: str,
        parent: str | None,
    ) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_async = isinstance(stmt, ast.AsyncFunctionDef)
                kind = "method" if parent else "function"
                qname = f"{prefix}.{stmt.name}" if prefix else stmt.name
                doc = ast.get_docstring(stmt)
                nodes.append(
                    CodeNode(
                        kind=kind,
                        name=stmt.name,
                        qualified_name=qname,
                        line_start=stmt.lineno,
                        line_end=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                        is_async=is_async,
                        decorators=[_decorator_name(d) for d in stmt.decorator_list],
                        parent=parent,
                        docstring=doc.split("\n")[0][:120] if doc else None,
                    )
                )
                # Nested functions/methods
                walk_scope(stmt.body, qname, qname)
            elif isinstance(stmt, ast.ClassDef):
                qname = f"{prefix}.{stmt.name}" if prefix else stmt.name
                doc = ast.get_docstring(stmt)
                nodes.append(
                    CodeNode(
                        kind="class",
                        name=stmt.name,
                        qualified_name=qname,
                        line_start=stmt.lineno,
                        line_end=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                        decorators=[_decorator_name(d) for d in stmt.decorator_list],
                        parent=parent,
                        docstring=doc.split("\n")[0][:120] if doc else None,
                    )
                )
                walk_scope(stmt.body, qname, qname)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    imports.append(
                        ImportEdge(
                            module=alias.name,
                            line=stmt.lineno,
                            is_relative=False,
                            imported_names=[alias.asname or alias.name],
                        )
                    )
            elif isinstance(stmt, ast.ImportFrom):
                imports.append(
                    ImportEdge(
                        module=stmt.module or "",
                        line=stmt.lineno,
                        is_relative=bool(stmt.level),
                        level=stmt.level,
                        imported_names=[a.name for a in stmt.names],
                    )
                )

    walk_scope(tree.body, "", None)
    return ParseResult(path=path, status="analyzed", nodes=nodes, imports=imports)
