"""Incremental graph updater for the Digital Twin (Module 1.1).

Instead of rebuilding the full graph on every change, this module patches
only the components and relationships affected by a specific set of changed
files.

For each changed file it:
  1. Removes all nodes and edges that originated from that file.
  2. Re-analyses the file (Python AST for .py, FeatureDiscovery tree-sitter
     for JS/TS/TSX).
  3. Re-registers the resulting components and relationships.
  4. Updates import edges between this file and the rest of the graph.

JS/TS integration:
  Uses the existing FeatureDiscovery (tree-sitter) to parse JS/TS/TSX files
  so their classes and functions appear in the Module 1 component graph with
  the same quality as Python components.  No second parser is introduced.

Thread-safety: The caller is responsible for holding any external lock.
  IncrementalUpdater itself is stateless — it mutates the objects passed in.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from digital_twin.config import TwinConfig, resolve_safe_path
from digital_twin.discovery import fingerprint_file
from digital_twin.event_store import EventStore
from digital_twin.graph_engine import DigitalTwinGraph
from digital_twin.identity import make_component_id, make_relationship_id
from digital_twin.models import (
    Component,
    ComponentType,
    DiscoveryState,
    Evidence,
    HealthState,
    RelationType,
    Relationship,
    RuntimeState,
    TwinEvent,
    VerificationState,
)
from digital_twin.parser import ParseResult, analyze_python_file

logger = logging.getLogger(__name__)

_EXT_TO_LANGUAGE = {
    ".py":   "python",
    ".js":   "javascript",
    ".ts":   "typescript",
    ".tsx":  "tsx",
    ".jsx":  "jsx",
    ".json": "json",
    ".yaml": "yaml",
    ".yml":  "yaml",
    ".toml": "toml",
    ".md":   "markdown",
}


@dataclass
class PatchResult:
    """Outcome of one incremental patch operation."""

    file_path: str
    change_type: str          # "added" | "modified" | "deleted"
    nodes_removed: int = 0
    nodes_added: int = 0
    edges_removed: int = 0
    edges_added: int = 0
    parse_errors: list[str] = field(default_factory=list)
    duration_ms: int = 0
    applied: bool = False
    removed_component_ids: list[str] = field(default_factory=list)
    added_component_ids: list[str] = field(default_factory=list)

    @property
    def net_nodes(self) -> int:
        return self.nodes_added - self.nodes_removed

    @property
    def net_edges(self) -> int:
        return self.edges_added - self.edges_removed


class IncrementalUpdater:
    """Patches the Digital Twin graph for a set of changed files.

    Parameters
    ----------
    config:
        TwinConfig — provides project root and allowed extensions.
    graph:
        The live DigitalTwinGraph to mutate.
    components:
        The service's ``_components`` dict (id → Component).
    path_to_id:
        The service's ``_path_to_id`` dict (abs_path/rel_path → component_id).
    event_store:
        EventStore for recording incremental events.
    """

    def __init__(
        self,
        config: TwinConfig,
        graph: DigitalTwinGraph,
        components: dict[str, Component],
        path_to_id: dict[str, str],
        event_store: EventStore,
    ) -> None:
        self._config = config
        self._graph = graph
        self._components = components
        self._path_to_id = path_to_id
        self._event_store = event_store

    # ── Public API ─────────────────────────────────────────────────────────

    def patch_files(
        self,
        changed: list[tuple[str, str]],   # [(abs_path, change_type), ...]
    ) -> list[PatchResult]:
        """Patch the graph for a list of changed files.

        Parameters
        ----------
        changed:
            Each element is ``(absolute_path, change_type)`` where
            ``change_type`` is ``"added"``, ``"modified"``, or ``"deleted"``.

        Returns
        -------
        list[PatchResult]
            One result per file, in the same order as *changed*.
        """
        results: list[PatchResult] = []
        for abs_path, change_type in changed:
            t0 = time.perf_counter()
            result = self._patch_one(abs_path, change_type)
            result.duration_ms = int((time.perf_counter() - t0) * 1000)
            results.append(result)
            self._emit_patch_event(result)
        return results

    # ── Core patch logic ───────────────────────────────────────────────────

    def _patch_one(self, abs_path: str, change_type: str) -> PatchResult:
        """Patch graph for a single file change."""
        result = PatchResult(file_path=abs_path, change_type=change_type)
        if change_type not in {"added", "modified", "deleted"}:
            result.parse_errors.append(f"unsupported change type: {change_type}")
            return result
        try:
            safe_path = resolve_safe_path(self._config.project_root, Path(abs_path))
            # Reject symlinks and files inside excluded directories
            if Path(abs_path).is_symlink():
                result.parse_errors.append(f"symlink rejected: {abs_path}")
                return result
            # Check all path segments against the excluded_dirs set
            path_parts = set(safe_path.parts)
            if path_parts & self._config.excluded_dirs:
                return result  # silently skip excluded dirs (e.g. node_modules)
        except (OSError, ValueError) as exc:
            result.parse_errors.append(f"path safety: {exc}")
            return result
        ext = safe_path.suffix.lower()
        if ext not in self._config.allowed_extensions:
            result.parse_errors.append(f"unsupported file type: {ext}")
            return result
        if change_type != "deleted":
            if not safe_path.is_file():
                result.parse_errors.append(f"file not found: {abs_path}")
                return result
            try:
                if safe_path.stat().st_size > self._config.max_file_bytes:
                    result.parse_errors.append("file exceeds maximum size")
                    return result
            except OSError as exc:
                result.parse_errors.append(f"stat error: {exc}")
                return result
        abs_path = str(safe_path)
        path = safe_path
        result.file_path = abs_path
        result.applied = True

        preserved_imports: list[tuple[str, str, dict[str, Any]]] = []
        if change_type != "deleted":
            candidate_ids = set(self._component_ids_for_file(path))
            for target_id in candidate_ids:
                for source_id, _, data in self._graph.graph.in_edges(target_id, data=True):
                    if source_id not in candidate_ids and data.get("type") == RelationType.IMPORTS.value:
                        preserved_imports.append((source_id, target_id, dict(data)))

        nodes_removed, edges_removed, removed_ids = self._evict_file(path)
        result.nodes_removed = nodes_removed
        result.edges_removed = edges_removed
        result.removed_component_ids = removed_ids

        if change_type == "deleted":
            return result

        lang = _EXT_TO_LANGUAGE.get(ext, "unknown")
        root = self._config.project_root.resolve()
        system_id = make_component_id("system", str(root), "AISS")
        created_component_ids: list[str] = []
        if not self._graph.has_component(system_id):
            self._register(Component(
                id=system_id,
                name="AISS",
                type=ComponentType.SYSTEM,
                source_path=str(root),
                verification_state=VerificationState.VERIFIED,
                discovery_state=DiscoveryState.ANALYZED,
                evidence=[Evidence(
                    source="incremental",
                    description="Project root observed during incremental patch",
                    confidence=1.0,
                )],
            ))
            created_component_ids.append(system_id)
            result.nodes_added += 1

        try:
            rel_path = path.relative_to(root).as_posix()
        except ValueError:
            rel_path = path.name

        sha = fingerprint_file(path, self._config.max_file_bytes) or ""
        now = datetime.now(UTC)
        file_id = make_component_id("file", rel_path, path.name)
        file_comp = Component(
            id=file_id,
            name=path.name,
            type=ComponentType.FILE,
            parent_id=system_id,
            source_path=abs_path,
            language=lang,
            fingerprint=sha or None,
            last_observed=now,
            last_verified=now,
            discovery_state=DiscoveryState.ANALYZED,
            verification_state=VerificationState.VERIFIED if sha else VerificationState.UNVERIFIED,
            attributes={
                "relative_path": rel_path,
                "size_bytes": path.stat().st_size,
                "sha256": sha,
            },
            evidence=[Evidence(
                source="incremental",
                description=f"File {change_type}: {rel_path}",
                confidence=1.0,
            )],
        )
        self._register(file_comp)
        self._path_to_id[abs_path] = file_id
        self._path_to_id[rel_path] = file_id
        result.nodes_added += 1
        self._add_contains(system_id, file_id, rel_path)
        result.edges_added += 1

        if ext == ".py":
            nodes, edges = self._analyze_python(
                path, abs_path, rel_path, file_id, result
            )
            result.nodes_added += nodes
            result.edges_added += edges
        elif ext in (".js", ".ts", ".tsx", ".jsx"):
            nodes, edges = self._analyze_jsts(
                path, abs_path, rel_path, file_id, lang, result
            )
            result.nodes_added += nodes
            result.edges_added += edges

        for source_id, target_id, data in preserved_imports:
            if not (self._graph.has_component(source_id) and self._graph.has_component(target_id)):
                continue
            try:
                self._graph.add_relationship(Relationship(
                    id=data["id"],
                    source_id=source_id,
                    target_id=target_id,
                    type=RelationType(data.get("type", RelationType.IMPORTS.value)),
                    is_verified=bool(data.get("is_verified", False)),
                    is_inferred=bool(data.get("is_inferred", False)),
                    confidence=float(data.get("confidence", 0.9)),
                    evidence=[item if isinstance(item, Evidence) else Evidence(**item)
                              for item in data.get("evidence", [])],
                ))
                result.edges_added += 1
            except (KeyError, TypeError, ValueError):
                continue

        result.added_component_ids = created_component_ids + [
            comp_id for comp_id, comp in self._components.items()
            if comp.source_path == abs_path
        ]
        return result

    def _component_ids_for_file(self, path: Path) -> list[str]:
        root = self._config.project_root.resolve()
        try:
            rel_path = path.relative_to(root).as_posix()
        except ValueError:
            rel_path = path.as_posix()
        normalized_path = str(path).casefold()
        matches: list[str] = []
        for comp_id, comp in self._components.items():
            source_match = False
            if comp.source_path:
                try:
                    source_match = str(Path(comp.source_path).resolve()).casefold() == normalized_path
                except OSError:
                    source_match = comp.source_path.casefold() == normalized_path
            if source_match or comp.attributes.get("relative_path") == rel_path:
                matches.append(comp_id)
        return matches

    def _evict_file(self, path: Path) -> tuple[int, int, list[str]]:
        """Remove all graph nodes/edges that came from *abs_path*.

        Returns (nodes_removed, edges_removed, removed_component_ids).
        """
        nodes_removed = 0
        edges_removed = 0
        ids_to_remove = self._component_ids_for_file(path)

        for cid in ids_to_remove:
            if self._graph.has_component(cid):
                out_edges = list(self._graph.graph.out_edges(cid))
                in_edges = list(self._graph.graph.in_edges(cid))
                edges_removed += len(out_edges) + len(in_edges)
                self._graph.remove_component(cid)
                nodes_removed += 1
            del self._components[cid]

        for key in [k for k, v in self._path_to_id.items() if v in ids_to_remove]:
            del self._path_to_id[key]

        return nodes_removed, edges_removed, ids_to_remove

    # ── Python analysis ────────────────────────────────────────────────────

    def _analyze_python(
        self,
        path: Path,
        abs_path: str,
        rel_path: str,
        file_id: str,
        result: PatchResult,
    ) -> tuple[int, int]:
        """AST-parse a Python file and register its components.

        Returns (nodes_added, edges_added).
        """
        nodes_added = 0
        edges_added = 0

        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError) as exc:
            result.parse_errors.append(f"read error: {exc}")
            return 0, 0

        parse = analyze_python_file(abs_path, source)

        if parse.status == "parse_error":
            result.parse_errors.append(f"parse error: {parse.error}")
            return 0, 0

        # Build node lookup for class-method parenting
        class_nodes: dict[str, str] = {}  # qualified_name → component_id
        for node in parse.nodes:
            if node.kind == "class":
                comp_type = ComponentType.CLASS
                parent_id = file_id
            elif node.kind in ("function", "method"):
                comp_type = ComponentType.FUNCTION
                # Method → belongs to its class
                parent_id = class_nodes.get(node.parent or "", file_id)
            else:
                continue

            comp_id = make_component_id(comp_type.value, rel_path, node.qualified_name)
            if node.kind == "class":
                class_nodes[node.qualified_name] = comp_id

            comp = Component(
                id=comp_id,
                name=node.name,
                type=comp_type,
                parent_id=parent_id,
                source_path=abs_path,
                line_start=node.line_start,
                line_end=node.line_end,
                language="python",
                verification_state=VerificationState.VERIFIED,
                discovery_state=DiscoveryState.ANALYZED,
                attributes={
                    "qualified_name": node.qualified_name,
                    "is_async": node.is_async,
                    "decorators": node.decorators,
                    "docstring": node.docstring,
                    "kind": node.kind,
                },
                evidence=[Evidence(
                    source="python_ast",
                    description=f"Incremental AST parse: {rel_path}",
                    confidence=1.0,
                )],
            )
            self._register(comp)
            nodes_added += 1
            if self._graph.has_component(parent_id):
                self._add_contains(parent_id, comp_id, node.qualified_name)
                edges_added += 1

        # Import edges — build pkg_map inline (same logic as service.py)
        pkg_map: dict[str, str] = {}
        for rp, cid in self._path_to_id.items():
            if not rp.endswith(".py"):
                continue
            stem = rp[:-3].replace("\\", ".").replace("/", ".")
            pkg_map[stem] = cid
            last = stem.split(".")[-1]
            if last not in pkg_map:
                pkg_map[last] = cid

        for imp in parse.imports:
            module = imp.module
            if not module or imp.is_relative:
                continue
            # Resolve module to a known file component
            target_id: str | None = None
            if module in pkg_map:
                target_id = pkg_map[module]
            else:
                parts = module.split(".")
                for n in range(len(parts), 0, -1):
                    candidate = ".".join(parts[:n])
                    if candidate in pkg_map:
                        target_id = pkg_map[candidate]
                        break
            if target_id and target_id != file_id and self._graph.has_component(target_id):
                rel_id = make_relationship_id(file_id, target_id, "imports", imp.line)
                try:
                    self._graph.add_relationship(Relationship(
                        id=rel_id,
                        source_id=file_id,
                        target_id=target_id,
                        type=RelationType.IMPORTS,
                        is_verified=True,
                        confidence=0.9,
                        evidence=[Evidence(
                            source="python_ast",
                            description=f"import {imp.module!r} at line {imp.line}",
                            confidence=0.9,
                            details={"line": imp.line},
                        )],
                    ))
                    edges_added += 1
                except Exception:
                    pass

        return nodes_added, edges_added

    # ── JS/TS analysis via existing FeatureDiscovery ───────────────────────

    def _analyze_jsts(
        self,
        path: Path,
        abs_path: str,
        rel_path: str,
        file_id: str,
        lang: str,
        result: PatchResult,
    ) -> tuple[int, int]:
        """Parse a JS/TS file using the existing tree-sitter FeatureDiscovery.

        Re-uses the production parser so Module 1 JS/TS components are
        identical in quality to those in the FeatureRegistry.

        Returns (nodes_added, edges_added).
        """
        nodes_added = 0
        edges_added = 0

        try:
            from registry.models import Language as SrcLang, SourceFile as SrcFile
            from discovery.feature_discovery import FeatureDiscovery
        except ImportError as exc:
            result.parse_errors.append(f"FeatureDiscovery import failed: {exc}")
            return 0, 0

        # Build a minimal SourceFile for the discovery API
        try:
            stat = path.stat()
            lang_enum = SrcLang(lang) if lang in (m.value for m in SrcLang) else SrcLang.JAVASCRIPT
            sf = SrcFile(
                path=abs_path,
                relative_path=rel_path,
                language=lang_enum,
                size_bytes=stat.st_size,
                line_count=0,
                sha256="",
            )
        except (OSError, ValueError) as exc:
            result.parse_errors.append(f"SourceFile build failed: {exc}")
            return 0, 0

        try:
            discovery = FeatureDiscovery()
            funcs, classes, imports = discovery.parse_file(sf)
        except Exception as exc:
            result.parse_errors.append(f"tree-sitter parse failed: {exc}")
            return 0, 0

        # Register class nodes
        class_id_map: dict[str, str] = {}  # class name → component_id
        for cls in classes:
            comp_id = make_component_id(
                ComponentType.CLASS.value, rel_path, cls.name
            )
            class_id_map[cls.name] = comp_id
            comp = Component(
                id=comp_id,
                name=cls.name,
                type=ComponentType.CLASS,
                parent_id=file_id,
                source_path=abs_path,
                line_start=cls.start_line,
                line_end=cls.end_line,
                language=lang,
                verification_state=VerificationState.VERIFIED,
                discovery_state=DiscoveryState.ANALYZED,
                attributes={
                    "methods": cls.methods,
                    "super_class": cls.super_class,
                    "is_exported": cls.is_exported,
                    "source": "tree_sitter",
                },
                evidence=[Evidence(
                    source="tree_sitter",
                    description=f"Class {cls.name} in {rel_path}",
                    confidence=1.0,
                )],
            )
            self._register(comp)
            nodes_added += 1
            if self._graph.has_component(file_id):
                self._add_contains(file_id, comp_id, cls.name)
                edges_added += 1

        # Register function/method nodes
        for fn in funcs:
            parent_id = file_id
            containing_classes = [
                (cls, class_id_map[cls.name])
                for cls in classes
                if cls.start_line <= fn.start_line <= cls.end_line
            ]
            if containing_classes:
                cls, parent_id = min(
                    containing_classes,
                    key=lambda item: item[0].end_line - item[0].start_line,
                )

            comp_id = make_component_id(
                ComponentType.FUNCTION.value,
                rel_path,
                f"{fn.name}:{fn.start_line}",
            )
            comp = Component(
                id=comp_id,
                name=fn.name,
                type=ComponentType.FUNCTION,
                parent_id=parent_id,
                source_path=abs_path,
                line_start=fn.start_line,
                line_end=fn.end_line,
                language=lang,
                verification_state=VerificationState.VERIFIED,
                discovery_state=DiscoveryState.ANALYZED,
                attributes={
                    "feature_type": fn.feature_type.value,
                    "is_async": fn.is_async,
                    "is_exported": fn.is_exported,
                    "parameters": fn.parameters,
                    "source": "tree_sitter",
                },
                evidence=[Evidence(
                    source="tree_sitter",
                    description=f"Function {fn.name} in {rel_path}",
                    confidence=1.0,
                )],
            )
            self._register(comp)
            nodes_added += 1
            if self._graph.has_component(parent_id):
                self._add_contains(parent_id, comp_id, fn.name)
                edges_added += 1

        # Import edges (resolve relative/alias imports to known file components)
        for imp in imports:
            module = imp.module
            resolved_rel = self._resolve_jsts_import(
                module, path.parent, self._config.project_root
            )
            if resolved_rel:
                target_id = (self._path_to_id.get(str(resolved_rel))
                             or self._path_to_id.get(resolved_rel.as_posix()))
                if target_id and target_id != file_id and self._graph.has_component(target_id):
                    rel_id = make_relationship_id(file_id, target_id, "imports", imp.line)
                    try:
                        self._graph.add_relationship(Relationship(
                            id=rel_id,
                            source_id=file_id,
                            target_id=target_id,
                            type=RelationType.IMPORTS,
                            is_verified=True,
                            confidence=0.85,
                            evidence=[Evidence(
                                source="tree_sitter",
                                description=f"import {module!r} at line {imp.line}",
                                confidence=0.85,
                                details={"line": imp.line, "is_resolved": True},
                            )],
                        ))
                        edges_added += 1
                    except Exception:
                        pass

        return nodes_added, edges_added

    # ── Helpers ────────────────────────────────────────────────────────────

    def _register(self, comp: Component) -> None:
        self._components[comp.id] = comp
        if comp.id not in self._graph.graph:
            self._graph.add_component(comp)
        else:
            # Update existing node data
            self._graph.graph.nodes[comp.id]["component"] = comp.model_dump(mode="json")

    def _add_contains(self, parent_id: str, child_id: str, label: str) -> None:
        if not self._graph.has_component(parent_id):
            return
        if not self._graph.has_component(child_id):
            return
        rel_id = make_relationship_id(parent_id, child_id, "contains")
        try:
            self._graph.add_relationship(Relationship(
                id=rel_id,
                source_id=parent_id,
                target_id=child_id,
                type=RelationType.CONTAINS,
                is_verified=True,
                confidence=1.0,
                evidence=[Evidence(
                    source="incremental",
                    description=f"contains {label}",
                    confidence=1.0,
                )],
            ))
        except Exception:
            pass

    def _emit_patch_event(self, result: PatchResult) -> None:
        import uuid
        event = TwinEvent(
            id=str(uuid.uuid4()),
            event_type="incremental_patch",
            severity="info" if not result.parse_errors else "warn",
            description=(
                f"Incremental patch {result.change_type}: "
                f"{Path(result.file_path).name} "
                f"(+{result.nodes_added} nodes, -{result.nodes_removed} nodes, "
                f"+{result.edges_added} edges, {result.duration_ms}ms)"
            ),
            metadata={
                "file_path": result.file_path,
                "change_type": result.change_type,
                "nodes_removed": result.nodes_removed,
                "nodes_added": result.nodes_added,
                "edges_removed": result.edges_removed,
                "edges_added": result.edges_added,
                "parse_errors": result.parse_errors,
                "duration_ms": result.duration_ms,
            },
        )
        try:
            self._event_store.append(event)
        except Exception:
            pass
