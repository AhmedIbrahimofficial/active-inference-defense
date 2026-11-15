"""Multi-language source code parser using tree-sitter.

Supports partial parsing — one malformed file must not stop analysis of others.
Extracts: files, classes, functions/methods, imports, decorators, docstrings,
type annotations, parameters, return types, async markers.
"""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path
from typing import Any

from intelligence.code.code_models import (
    AnalysisConfidence,
    CodeEntity,
    CodeIntelligenceSnapshot,
    SourceLocation,
    make_entity_id,
)

logger = logging.getLogger(__name__)


class CodeParser:
    """Tree-sitter based source code parser for Python, JS, TS, TSX."""

    def __init__(self) -> None:
        self._parsers: dict[str, Any] = {}
        self._init_parsers()

    def _init_parsers(self) -> None:
        """Initialize tree-sitter parsers. Missing grammars are skipped."""
        try:
            import tree_sitter_python as tspython
            from tree_sitter import Language, Parser
            py_lang = Language(tspython.language())
            self._parsers["python"] = Parser(py_lang)
        except Exception as exc:
            logger.warning("Python grammar unavailable: %s", exc)

        try:
            import tree_sitter_javascript as tsjs
            from tree_sitter import Language, Parser
            js_lang = Language(tsjs.language())
            js_parser = Parser(js_lang)
            self._parsers["javascript"] = js_parser
            self._parsers["jsx"] = js_parser
        except Exception as exc:
            logger.warning("JavaScript grammar unavailable: %s", exc)

        try:
            import tree_sitter_typescript as tsts
            from tree_sitter import Language, Parser
            ts_lang = Language(tsts.language_typescript())
            tsx_lang = Language(tsts.language_tsx())
            self._parsers["typescript"] = Parser(ts_lang)
            self._parsers["tsx"] = Parser(tsx_lang)
        except Exception as exc:
            logger.warning("TypeScript grammar unavailable: %s", exc)

    def parse_file(self, file_path: str, language: str) -> CodeIntelligenceSnapshot:
        """Parse a single file. Never raises — returns errors in parse_errors."""
        t0 = time.perf_counter()
        snapshot = CodeIntelligenceSnapshot(file_path=file_path, language=language)

        try:
            path = Path(file_path)
            if not path.exists():
                snapshot.parse_errors.append(f"File not found: {file_path}")
                return snapshot

            source_bytes = path.read_bytes()
            snapshot.entities = self.parse_source(
                source_bytes, file_path, language
            )
        except Exception as exc:
            snapshot.parse_errors.append(f"Parse error in {file_path}: {exc}")
            logger.debug("Parse error %s: %s", file_path, exc)

        snapshot.analysis_duration_ms = int((time.perf_counter() - t0) * 1000)
        return snapshot

    def parse_source(
        self, source_bytes: bytes, file_path: str, language: str
    ) -> list[CodeEntity]:
        """Parse source from bytes. Useful for in-memory source (tests etc)."""
        lang = language.lower()
        parser = self._parsers.get(lang)

        if parser is None:
            logger.debug("No parser for language '%s', falling back to regex", lang)
            return self._fallback_parse(source_bytes, file_path, language)

        try:
            tree = parser.parse(source_bytes)
        except Exception as exc:
            logger.debug("tree-sitter parse error %s: %s", file_path, exc)
            return self._fallback_parse(source_bytes, file_path, language)

        if lang == "python":
            return self._extract_python(tree, source_bytes, file_path)
        elif lang in ("javascript", "jsx"):
            return self._extract_js_ts(tree, source_bytes, file_path, lang)
        elif lang in ("typescript", "tsx"):
            return self._extract_js_ts(tree, source_bytes, file_path, lang)
        return []

    # ── Python extraction ──────────────────────────────────────────────

    def _extract_python(
        self, tree: Any, source: bytes, file_path: str
    ) -> list[CodeEntity]:
        entities: list[CodeEntity] = []
        lines = source.decode("utf-8", errors="replace").splitlines()

        def _text(node: Any) -> str:
            try:
                return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
            except Exception:
                return ""

        def _node_text_at(start_byte: int, end_byte: int) -> str:
            return source[start_byte:end_byte].decode("utf-8", errors="replace")

        def _loc(node: Any) -> SourceLocation:
            span = _node_text_at(node.start_byte, node.end_byte)
            return SourceLocation(
                file_path=file_path,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                start_col=node.start_point[1],
                end_col=node.end_point[1],
                content_hash=hashlib.sha256(span.encode()).hexdigest()[:12],
            )

        def _get_docstring(body_node: Any) -> str:
            """Extract docstring from a function/class body node."""
            if body_node is None:
                return ""
            for child in body_node.children:
                if child.type == "expression_statement":
                    for c in child.children:
                        if c.type in ("string", "concatenated_string"):
                            return _text(c).strip("\"' \n")
            return ""

        def _get_decorators(node: Any) -> list[str]:
            decorators: list[str] = []
            for sibling in node.parent.children if node.parent else []:
                if sibling.id == node.id:
                    break
                if sibling.type == "decorator":
                    decorators.append(_text(sibling).lstrip("@").strip())
            return decorators

        def _walk(node: Any, parent_qname: str, parent_id: str, depth: int) -> None:
            if depth > 20:
                return

            if node.type in ("function_definition", "async_function_definition"):
                name_node = node.child_by_field_name("name")
                name = _text(name_node) if name_node else ""
                if not name:
                    return
                qname = f"{parent_qname}.{name}" if parent_qname else name
                is_async = node.type == "async_function_definition"

                # Parameters
                params: list[str] = []
                params_node = node.child_by_field_name("parameters")
                if params_node:
                    for p in params_node.children:
                        if p.type == "identifier":
                            params.append(_text(p))
                        elif p.type in ("typed_parameter", "default_parameter",
                                         "typed_default_parameter"):
                            id_node = p.child_by_field_name("name") or (
                                p.children[0] if p.children else None
                            )
                            if id_node:
                                params.append(_text(id_node))

                # Return type
                ret_type = ""
                ret_node = node.child_by_field_name("return_type")
                if ret_node:
                    ret_type = _text(ret_node).lstrip("->").strip()

                # Docstring
                body_node = node.child_by_field_name("body")
                docstring = _get_docstring(body_node)

                # Decorators
                decorators = _get_decorators(node)

                entity_type = "method" if any(
                    e.entity_type == "class" and e.entity_id == parent_id
                    for e in entities
                ) else "function"
                eid = make_entity_id(file_path, entity_type, qname)
                entity = CodeEntity(
                    entity_id=eid,
                    entity_type=entity_type,
                    qualified_name=qname,
                    name=name,
                    file_path=file_path,
                    language="python",
                    location=_loc(node),
                    parameters=params,
                    return_type=ret_type,
                    decorators=decorators,
                    docstring=docstring,
                    is_async=is_async,
                    is_exported=not name.startswith("_"),
                    parent_id=parent_id,
                )
                entities.append(entity)

                # Recurse into body for nested functions
                if body_node:
                    for child in body_node.children:
                        _walk(child, qname, eid, depth + 1)

            elif node.type == "class_definition":
                name_node = node.child_by_field_name("name")
                name = _text(name_node) if name_node else ""
                if not name:
                    return
                qname = f"{parent_qname}.{name}" if parent_qname else name

                body_node = node.child_by_field_name("body")
                docstring = _get_docstring(body_node)
                decorators = _get_decorators(node)

                # Superclass
                args_node = node.child_by_field_name("superclasses")
                superclass = _text(args_node).strip("()") if args_node else ""

                eid = make_entity_id(file_path, "class", qname)
                entity = CodeEntity(
                    entity_id=eid,
                    entity_type="class",
                    qualified_name=qname,
                    name=name,
                    file_path=file_path,
                    language="python",
                    location=_loc(node),
                    decorators=decorators,
                    docstring=docstring,
                    is_exported=not name.startswith("_"),
                    parent_id=parent_id,
                    attributes={"superclass": superclass} if superclass else {},
                )
                entities.append(entity)

                # Walk class body
                if body_node:
                    for child in body_node.children:
                        _walk(child, qname, eid, depth + 1)

            elif node.type in ("import_statement", "import_from_statement"):
                loc = _loc(node)
                raw = _text(node)
                eid = make_entity_id(file_path, "import", raw[:60])
                entity = CodeEntity(
                    entity_id=eid,
                    entity_type="import",
                    qualified_name=raw.strip(),
                    name=raw.strip(),
                    file_path=file_path,
                    language="python",
                    location=loc,
                    parent_id=parent_id,
                )
                entities.append(entity)

            else:
                for child in node.children:
                    _walk(child, parent_qname, parent_id, depth + 1)

        # Add a file-level entity
        module_name = Path(file_path).stem
        file_eid = make_entity_id(file_path, "file", module_name)
        entities.append(CodeEntity(
            entity_id=file_eid,
            entity_type="file",
            qualified_name=module_name,
            name=Path(file_path).name,
            file_path=file_path,
            language="python",
            location=SourceLocation(file_path=file_path, start_line=1,
                                     end_line=len(source.splitlines())),
        ))

        # Walk top-level
        for child in tree.root_node.children:
            _walk(child, "", "", 0)

        return entities

    # ── JS/TS extraction ───────────────────────────────────────────────

    def _extract_js_ts(
        self, tree: Any, source: bytes, file_path: str, language: str
    ) -> list[CodeEntity]:
        entities: list[CodeEntity] = []

        def _text(node: Any) -> str:
            try:
                return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
            except Exception:
                return ""

        def _loc(node: Any) -> SourceLocation:
            span = source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
            return SourceLocation(
                file_path=file_path,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                start_col=node.start_point[1],
                end_col=node.end_point[1],
                content_hash=hashlib.sha256(span.encode()).hexdigest()[:12],
            )

        def _params_from_formal_params(node: Any) -> list[str]:
            params: list[str] = []
            for child in node.children:
                if child.type == "identifier":
                    params.append(_text(child))
                elif child.type in ("required_parameter", "optional_parameter",
                                     "rest_pattern", "assignment_pattern"):
                    for subchild in child.children:
                        if subchild.type == "identifier":
                            params.append(_text(subchild))
                            break
            return params

        def _walk(node: Any, parent_qname: str, parent_id: str, depth: int) -> None:
            if depth > 20:
                return

            # Function declarations: function foo() {}
            if node.type in ("function_declaration", "function"):
                name_node = node.child_by_field_name("name")
                name = _text(name_node) if name_node else "<anonymous>"
                qname = f"{parent_qname}.{name}" if parent_qname else name
                params: list[str] = []
                p_node = node.child_by_field_name("parameters")
                if p_node:
                    params = _params_from_formal_params(p_node)
                is_async = any(c.type == "async" for c in node.children)
                eid = make_entity_id(file_path, "function", qname)
                entities.append(CodeEntity(
                    entity_id=eid,
                    entity_type="function",
                    qualified_name=qname,
                    name=name,
                    file_path=file_path,
                    language=language,
                    location=_loc(node),
                    parameters=params,
                    is_async=is_async,
                    parent_id=parent_id,
                ))
                body = node.child_by_field_name("body")
                if body:
                    for child in body.children:
                        _walk(child, qname, eid, depth + 1)

            # Arrow functions: const foo = () => {}
            elif node.type == "variable_declaration":
                for declarator in node.children:
                    if declarator.type == "variable_declarator":
                        name_node = declarator.child_by_field_name("name")
                        val_node = declarator.child_by_field_name("value")
                        if name_node and val_node and val_node.type == "arrow_function":
                            name = _text(name_node)
                            qname = f"{parent_qname}.{name}" if parent_qname else name
                            params = []
                            p_node = val_node.child_by_field_name("parameters")
                            if p_node:
                                params = _params_from_formal_params(p_node)
                            is_async = any(c.type == "async" for c in val_node.children)
                            eid = make_entity_id(file_path, "function", qname)
                            entities.append(CodeEntity(
                                entity_id=eid,
                                entity_type="function",
                                qualified_name=qname,
                                name=name,
                                file_path=file_path,
                                language=language,
                                location=_loc(val_node),
                                parameters=params,
                                is_async=is_async,
                                is_exported=False,
                                parent_id=parent_id,
                            ))

            # Class declarations
            elif node.type == "class_declaration":
                name_node = node.child_by_field_name("name")
                name = _text(name_node) if name_node else "<anonymous_class>"
                qname = f"{parent_qname}.{name}" if parent_qname else name
                eid = make_entity_id(file_path, "class", qname)
                entities.append(CodeEntity(
                    entity_id=eid,
                    entity_type="class",
                    qualified_name=qname,
                    name=name,
                    file_path=file_path,
                    language=language,
                    location=_loc(node),
                    parent_id=parent_id,
                ))
                body = node.child_by_field_name("body")
                if body:
                    for child in body.children:
                        _walk(child, qname, eid, depth + 1)

            # Method definitions inside classes
            elif node.type == "method_definition":
                name_node = node.child_by_field_name("name")
                name = _text(name_node) if name_node else "<method>"
                qname = f"{parent_qname}.{name}" if parent_qname else name
                params = []
                p_node = node.child_by_field_name("parameters")
                if p_node:
                    params = _params_from_formal_params(p_node)
                is_async = any(c.type == "async" for c in node.children)
                eid = make_entity_id(file_path, "method", qname)
                entities.append(CodeEntity(
                    entity_id=eid,
                    entity_type="method",
                    qualified_name=qname,
                    name=name,
                    file_path=file_path,
                    language=language,
                    location=_loc(node),
                    parameters=params,
                    is_async=is_async,
                    parent_id=parent_id,
                ))

            # Import statements
            elif node.type == "import_statement":
                raw = _text(node)
                eid = make_entity_id(file_path, "import", raw[:60])
                entities.append(CodeEntity(
                    entity_id=eid,
                    entity_type="import",
                    qualified_name=raw.strip(),
                    name=raw.strip(),
                    file_path=file_path,
                    language=language,
                    location=_loc(node),
                    parent_id=parent_id,
                ))

            # Export statements — recurse into them
            elif node.type in ("export_statement", "export_default_declaration"):
                for child in node.children:
                    _walk(child, parent_qname, parent_id, depth + 1)

            else:
                for child in node.children:
                    _walk(child, parent_qname, parent_id, depth + 1)

        # File-level entity
        module_name = Path(file_path).stem
        file_eid = make_entity_id(file_path, "file", module_name)
        entities.append(CodeEntity(
            entity_id=file_eid,
            entity_type="file",
            qualified_name=module_name,
            name=Path(file_path).name,
            file_path=file_path,
            language=language,
            location=SourceLocation(
                file_path=file_path,
                start_line=1,
                end_line=len(source.splitlines()),
            ),
        ))

        for child in tree.root_node.children:
            _walk(child, "", "", 0)

        return entities

    # ── Fallback: regex-based extraction when tree-sitter unavailable ──

    def _fallback_parse(
        self, source_bytes: bytes, file_path: str, language: str
    ) -> list[CodeEntity]:
        """Minimal regex-based extraction when tree-sitter is not available."""
        import re
        entities: list[CodeEntity] = []
        source = source_bytes.decode("utf-8", errors="replace")
        lines = source.splitlines()

        # Python: match def and class
        if language == "python":
            for i, line in enumerate(lines, start=1):
                m = re.match(r"^(async\s+)?def\s+(\w+)\s*\(([^)]*)\)", line)
                if m:
                    name = m.group(2)
                    params = [p.strip().split(":")[0].split("=")[0].strip()
                              for p in m.group(3).split(",") if p.strip()]
                    eid = make_entity_id(file_path, "function", name)
                    entities.append(CodeEntity(
                        entity_id=eid,
                        entity_type="function",
                        qualified_name=name,
                        name=name,
                        file_path=file_path,
                        language="python",
                        location=SourceLocation(file_path=file_path,
                                                 start_line=i, end_line=i),
                        parameters=params,
                        is_async=bool(m.group(1)),
                    ))
                m2 = re.match(r"^class\s+(\w+)", line)
                if m2:
                    name = m2.group(1)
                    eid = make_entity_id(file_path, "class", name)
                    entities.append(CodeEntity(
                        entity_id=eid,
                        entity_type="class",
                        qualified_name=name,
                        name=name,
                        file_path=file_path,
                        language="python",
                        location=SourceLocation(file_path=file_path,
                                                 start_line=i, end_line=i),
                    ))

        module_name = Path(file_path).stem
        file_eid = make_entity_id(file_path, "file", module_name)
        entities.insert(0, CodeEntity(
            entity_id=file_eid,
            entity_type="file",
            qualified_name=module_name,
            name=Path(file_path).name,
            file_path=file_path,
            language=language,
            location=SourceLocation(file_path=file_path, start_line=1,
                                     end_line=len(lines)),
        ))
        return entities
