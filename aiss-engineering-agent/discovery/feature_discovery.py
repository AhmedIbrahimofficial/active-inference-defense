"""Parse source files with tree-sitter to extract functions, classes, and imports.

Supports JavaScript, TypeScript, TSX, and Python.  Uses the tree-sitter
grammars already installed in the environment to build an AST per file and
walk it for feature nodes.
"""

from __future__ import annotations

from pathlib import Path

from tree_sitter import Language, Node, Parser

from config import config
from registry.models import (
    ClassDef,
    FeatureType,
    FunctionDef,
    ImportDef,
    SourceFile,
)
from registry.models import (
    Language as SrcLanguage,
)

# ── Grammar registry ───────────────────────────────────────────────────────

_parsers: dict[str, Parser] = {}


def _get_parser(language: str) -> Parser:
    """Return a cached tree-sitter Parser for the given language."""
    if language in _parsers:
        return _parsers[language]

    if language in ("javascript", "jsx"):
        import tree_sitter_javascript as tsjs

        lang = Language(tsjs.language())
    elif language == "typescript":
        import tree_sitter_typescript as tsts

        lang = Language(tsts.language_typescript())
    elif language == "tsx":
        import tree_sitter_typescript as tsts

        lang = Language(tsts.language_tsx())
    elif language == "python":
        import tree_sitter_python as tspy

        lang = Language(tspy.language())
    else:
        raise ValueError(f"Unsupported language: {language}")

    parser = Parser(lang)
    _parsers[language] = parser
    return parser


# ── Helpers ────────────────────────────────────────────────────────────────


def _node_text(node: Node, source: bytes) -> str:
    """Extract the text of a tree-sitter node."""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _get_field(node: Node, field_name: str) -> Node | None:
    """Get a named field child, handling version differences."""
    child = node.child_by_field_name(field_name)
    if child is not None:
        return child
    # Fallback: search children by type
    for child in node.children:
        if child.type == field_name:
            return child
    return None


def _is_exported(node: Node) -> bool:
    """Check if a node is part of an export statement."""
    parent = node.parent
    if parent is None:
        return False
    # export function foo() {}
    if parent.type in ("export_statement", "export_clause", "export_specifier"):
        return True
    # module.exports = { foo }  or  export default foo
    grandparent = parent.parent
    if grandparent is not None and grandparent.type == "export_statement":
        return True
    return False


def _is_async(node: Node) -> bool:
    """Check if a function node is async."""
    for child in node.children:
        if child.type == "async":
            return True
    return False


def _extract_params(node: Node | None, source: bytes) -> list[str]:
    """Extract parameter names from a formal_parameters node."""
    if node is None:
        return []
    params: list[str] = []
    for child in node.children:
        if child.type in ("identifier", "shorthand_property_identifier"):
            params.append(_node_text(child, source))
        elif child.type == "assignment_pattern":
            # default parameter: name = value
            left = _get_field(child, "left")
            if left is not None:
                params.append(_node_text(left, source))
        elif child.type == "rest_pattern":
            # ...args
            inner = child.child_by_field_name("name")
            if inner:
                params.append("..." + _node_text(inner, source))
        # Python-specific
        elif child.type == "identifier":
            params.append(_node_text(child, source))
        elif child.type == "typed_parameter":
            name_node = child.child_by_field_name("name")
            if name_node:
                params.append(_node_text(name_node, source))
    return params


# ── JS/TS feature extraction ───────────────────────────────────────────────


def _extract_js_features(
    root: Node, source: bytes, file_path: str, language: SrcLanguage
) -> tuple[list[FunctionDef], list[ClassDef], list[ImportDef]]:
    """Walk a JS/TS AST and extract functions, classes, and imports."""
    functions: list[FunctionDef] = []
    classes: list[ClassDef] = []
    imports: list[ImportDef] = []

    def visit(node: Node) -> None:
        # ── Functions ──
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            name = _node_text(name_node, source) if name_node else "<anonymous>"
            params = _extract_params(params_node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    file_path=file_path,
                    language=language,
                    feature_type=FeatureType.FUNCTION,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    parameters=params,
                    is_exported=_is_exported(node),
                    is_async=_is_async(node),
                )
            )

        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            name = _node_text(name_node, source) if name_node else "<anonymous>"
            params = _extract_params(params_node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    file_path=file_path,
                    language=language,
                    feature_type=FeatureType.METHOD,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    parameters=params,
                    is_exported=False,
                    is_async=_is_async(node),
                )
            )

        elif node.type == "arrow_function":
            # Only capture named arrow functions: const foo = () => {}
            parent = node.parent
            if parent is not None and parent.type == "variable_declarator":
                grandparent = parent.parent
                if grandparent is not None and grandparent.type == "lexical_declaration":
                    name_node = parent.child_by_field_name("name")
                    if name_node and name_node.type == "identifier":
                        name = _node_text(name_node, source)
                        params_node = node.child_by_field_name("parameters")
                        params = _extract_params(params_node, source)
                        # Determine if this is a React component
                        ftype = FeatureType.ARROW_FUNCTION
                        if name[0].isupper() and language in (
                            SrcLanguage.TSX, SrcLanguage.TYPESCRIPT, SrcLanguage.JSX
                        ):
                            ftype = FeatureType.COMPONENT
                        functions.append(
                            FunctionDef(
                                name=name,
                                file_path=file_path,
                                language=language,
                                feature_type=ftype,
                                start_line=node.start_point[0] + 1,
                                end_line=node.end_point[0] + 1,
                                parameters=params,
                                is_exported=_is_exported(grandparent),
                                is_async=_is_async(node),
                            )
                        )

        elif node.type in ("export_statement",):
            # Handle: export const foo = createServerFn(...)
            for child in node.children:
                if child.type == "lexical_declaration":
                    for decl in child.children:
                        if decl.type == "variable_declarator":
                            name_node = decl.child_by_field_name("name")
                            value_node = decl.child_by_field_name("value")
                            if name_node and value_node:
                                name = _node_text(name_node, source)
                                val_text = _node_text(value_node, source)
                                if "createServerFn" in val_text or "createServerFn" in _node_text(child, source):
                                    functions.append(
                                        FunctionDef(
                                            name=name,
                                            file_path=file_path,
                                            language=language,
                                            feature_type=FeatureType.SERVER_FN,
                                            start_line=node.start_point[0] + 1,
                                            end_line=node.end_point[0] + 1,
                                            is_exported=True,
                                            is_async="async" in val_text,
                                        )
                                    )

        # ── Classes ──
        elif node.type == "class_declaration":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source) if name_node else "<anonymous>"
            methods: list[str] = []
            for child in node.children:
                if child.type == "method_definition" or child.type == "function_definition":
                    method_name_node = child.child_by_field_name("name")
                    if method_name_node:
                        methods.append(_node_text(method_name_node, source))
            # Check for heritage clause (extends)
            super_class = None
            heritage = node.child_by_field_name("heritage")
            if heritage is not None:
                for h_child in heritage.children:
                    if h_child.type == "class_heritage":
                        for hc in h_child.children:
                            if hc.type == "extends_clause":
                                value = hc.child_by_field_name("value")
                                if value:
                                    super_class = _node_text(value, source)

            classes.append(
                ClassDef(
                    name=name,
                    file_path=file_path,
                    language=language,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    methods=methods,
                    is_exported=_is_exported(node),
                    super_class=super_class,
                )
            )

        # ── Imports ──
        elif node.type == "import_statement":
            # import { foo } from 'module'
            source_node = node.child_by_field_name("source")
            module = ""
            if source_node:
                module = _node_text(source_node, source).strip("'\"")
            names: list[str] = []
            for child in node.children:
                if child.type == "import_clause":
                    _collect_import_names(child, source, names)
            imports.append(
                ImportDef(
                    source_file=file_path,
                    module=module,
                    imported_names=names,
                    import_type="import",
                    line=node.start_point[0] + 1,
                )
            )

        elif node.type == "call_expression" and node.child_count >= 2:
            # require('module') in JS
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn_node and _node_text(fn_node, source) == "require" and args_node:
                for arg in args_node.children:
                    if arg.type == "string":
                        module = _node_text(arg, source).strip("'\"")
                        imports.append(
                            ImportDef(
                                source_file=file_path,
                                module=module,
                                imported_names=[],
                                import_type="require",
                                line=node.start_point[0] + 1,
                            )
                        )

        for child in node.children:
            visit(child)

    def _collect_import_names(node: Node, source: bytes, names: list[str]) -> None:
        if node.type == "identifier":
            names.append(_node_text(node, source))
        elif node.type == "namespace_import":
            # import * as foo
            for c in node.children:
                if c.type == "identifier":
                    names.append("* as " + _node_text(c, source))
        elif node.type == "default_import":
            for c in node.children:
                if c.type == "identifier":
                    names.append(_node_text(c, source))
        for child in node.children:
            _collect_import_names(child, source, names)

    visit(root)
    return functions, classes, imports


# ── Python feature extraction ──────────────────────────────────────────────


def _extract_py_features(
    root: Node, source: bytes, file_path: str
) -> tuple[list[FunctionDef], list[ClassDef], list[ImportDef]]:
    """Walk a Python AST and extract functions, classes, and imports."""
    functions: list[FunctionDef] = []
    classes: list[ClassDef] = []
    imports: list[ImportDef] = []

    def visit(node: Node) -> None:
        if node.type == "function_definition":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source) if name_node else "<anonymous>"
            params: list[str] = []
            params_node = node.child_by_field_name("parameters")
            if params_node:
                for child in params_node.children:
                    if child.type == "identifier":
                        params.append(_node_text(child, source))
                    elif child.type == "default_parameter" or child.type == "typed_parameter":
                        name_child = child.child_by_field_name("name")
                        if name_child:
                            params.append(_node_text(name_child, source))
                    elif child.type == "list_splat_pattern":
                        # *args
                        for c in child.children:
                            if c.type == "identifier":
                                params.append("*" + _node_text(c, source))
                    elif child.type == "dictionary_splat_pattern":
                        # **kwargs
                        for c in child.children:
                            if c.type == "identifier":
                                params.append("**" + _node_text(c, source))

            is_exported = False
            # Check for __all__ or @property/@staticmethod decorators
            decorators = []
            for child in node.children:
                if child.type == "decorator":
                    decorators.append(_node_text(child, source))
            # In Python, "exported" typically means name doesn't start with _
            is_exported = not name.startswith("_")

            functions.append(
                FunctionDef(
                    name=name,
                    file_path=file_path,
                    language=SrcLanguage.PYTHON,
                    feature_type=FeatureType.FUNCTION,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    parameters=params,
                    is_exported=is_exported,
                    is_async="async" in _node_text(node, source).split("(")[0],
                )
            )

        elif node.type == "class_definition":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source) if name_node else "<anonymous>"
            methods: list[str] = []
            super_classes: list[str] = []
            for child in node.children:
                if child.type == "block":
                    for block_child in child.children:
                        if block_child.type == "function_definition":
                            method_name = block_child.child_by_field_name("name")
                            if method_name:
                                methods.append(_node_text(method_name, source))
                elif child.type == "argument_list":
                    for arg in child.children:
                        if arg.type == "identifier":
                            super_classes.append(_node_text(arg, source))
                elif child.type == "superclasses":
                    for sc_child in child.children:
                        if sc_child.type == "identifier":
                            super_classes.append(_node_text(sc_child, source))

            super_class = super_classes[0] if super_classes else None

            classes.append(
                ClassDef(
                    name=name,
                    file_path=file_path,
                    language=SrcLanguage.PYTHON,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    methods=methods,
                    is_exported=not name.startswith("_"),
                    super_class=super_class,
                )
            )

        elif node.type == "import_statement":
            # import os, sys
            names: list[str] = []
            module_parts: list[str] = []
            for child in node.children:
                if child.type == "dotted_name":
                    mod = _node_text(child, source)
                    module_parts.append(mod)
                    names.append(mod)
            imports.append(
                ImportDef(
                    source_file=file_path,
                    module=".".join(module_parts) if module_parts else "",
                    imported_names=names,
                    import_type="import",
                    line=node.start_point[0] + 1,
                )
            )

        elif node.type == "import_from_statement":
            # from foo.bar import baz, qux
            module_node = node.child_by_field_name("module_name")
            module = ""
            if module_node:
                module = _node_text(module_node, source)
            names: list[str] = []
            for child in node.children:
                if child.type == "dotted_name" and child is not module_node:
                    names.append(_node_text(child, source))
                elif child.type == "wildcard_import":
                    names.append("*")
            imports.append(
                ImportDef(
                    source_file=file_path,
                    module=module,
                    imported_names=names,
                    import_type="from_import",
                    line=node.start_point[0] + 1,
                )
            )

        for child in node.children:
            visit(child)

    visit(root)
    return functions, classes, imports


# ── Public API ─────────────────────────────────────────────────────────────


class FeatureDiscovery:
    """Discovers functions, classes, and imports in source files."""

    def __init__(self) -> None:
        self.cfg = config

    def parse_file(self, source_file: SourceFile) -> tuple[list[FunctionDef], list[ClassDef], list[ImportDef]]:
        """Parse a single source file and return its features.

        Args:
            source_file: The SourceFile to parse.

        Returns:
            A tuple of (functions, classes, imports).
        """
        path = Path(source_file.path)
        try:
            with open(path, "rb") as f:
                source_bytes = f.read()
        except (OSError, PermissionError):
            return [], [], []

        language_str = source_file.language.value
        try:
            parser = _get_parser(language_str)
        except ValueError:
            return [], [], []

        tree = parser.parse(source_bytes)
        root = tree.root_node

        if language_str == "python":
            return _extract_py_features(root, source_bytes, source_file.path)
        else:
            lang_enum = SrcLanguage(language_str)
            return _extract_js_features(root, source_bytes, source_file.path, lang_enum)

    def discover_all(
        self, source_files: list[SourceFile]
    ) -> tuple[list[FunctionDef], list[ClassDef], list[ImportDef]]:
        """Parse all source files and aggregate results.

        Args:
            source_files: List of SourceFile objects from SourceScanner.

        Returns:
            A tuple of (all_functions, all_classes, all_imports).
        """
        all_functions: list[FunctionDef] = []
        all_classes: list[ClassDef] = []
        all_imports: list[ImportDef] = []

        for sf in source_files:
            funcs, classes, imports = self.parse_file(sf)
            all_functions.extend(funcs)
            all_classes.extend(classes)
            all_imports.extend(imports)

        return all_functions, all_classes, all_imports
