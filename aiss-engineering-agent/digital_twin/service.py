"""DigitalTwinService — Module 1.1 (Live Incremental Digital Twin Engine).

Upgrades from Module 1.0:
  Gap 1 — Watcher integration: watchfiles events → DigitalTwinService.patch()
  Gap 2 — Incremental graph: only changed files are re-parsed/re-registered
  Gap 3 — Graph persistence: graph saved to SQLite; recovered on restart
  Gap 4 — JS/TS integration: existing tree-sitter FeatureDiscovery merged in

Thread safety:
  All graph mutations go through self._lock (RLock) so watcher callbacks
  cannot race with API queries or a concurrent full scan.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from digital_twin.change_tracker import ChangeSet, ChangeTracker
from digital_twin.config import TwinConfig, resolve_safe_path
from digital_twin.discovery import FileRecord, discover_files
from digital_twin.event_store import EventStore
from digital_twin.graph_engine import DigitalTwinGraph
from digital_twin.identity import make_component_id, make_relationship_id
from digital_twin.import_resolution import (
    build_python_module_map,
    resolve_jsts_import,
    resolve_python_import,
)
from digital_twin.incremental import IncrementalUpdater, PatchResult
from digital_twin.models import (
    Component,
    ComponentSummary,
    ComponentType,
    DiscoveryState,
    DiscoveryStatus,
    Evidence,
    HealthState,
    RelationType,
    Relationship,
    RuntimeState,
    SearchResult,
    TwinEvent,
    VerificationState,
)
from digital_twin.parser import ParseResult, analyze_python_file
from digital_twin.persistence import GraphPersistence

logger = logging.getLogger(__name__)

_COMPONENT_ID_RE = re.compile(r"^[A-Za-z0-9:_.\-/]{1,256}$")

_EXT_TO_LANGUAGE = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".tsx": "tsx", ".jsx": "jsx", ".json": "json",
    ".yaml": "yaml", ".yml": "yaml", ".toml": "toml", ".md": "markdown",
}


def _validate_component_id(component_id: str) -> str:
    """Raise ValueError for invalid/unsafe component IDs from API inputs."""
    if not isinstance(component_id, str):
        raise ValueError("component_id must be a string")
    component_id = component_id.strip()
    if not component_id:
        raise ValueError("component_id must not be empty")
    if len(component_id) > 256:
        raise ValueError("component_id exceeds maximum length of 256")
    if any(ord(c) < 32 for c in component_id):
        raise ValueError(f"component_id contains control characters: {component_id!r}")
    if not _COMPONENT_ID_RE.match(component_id):
        raise ValueError(f"component_id contains disallowed characters: {component_id!r}")
    if ".." in component_id.split("/") or ".." in component_id.split("\\"):
        raise ValueError(f"component_id contains path traversal: {component_id!r}")
    return component_id


def _discovery_state_for_ext(ext: str) -> str:
    return DiscoveryState.ANALYZED if ext == ".py" else DiscoveryState.DISCOVERED


class DigitalTwinService:
    """Module 1.1 service: discovery → parsing → graph → persist → watcher → queries."""

    def __init__(
        self,
        config: TwinConfig | None = None,
        db_path: Path | None = None,
    ) -> None:
        self._config = config or TwinConfig()
        self._graph = DigitalTwinGraph()
        self._event_store = EventStore(db_path=db_path)
        self._persistence = GraphPersistence(db_path=db_path)
        self._change_tracker = ChangeTracker()
        self._status = DiscoveryStatus()
        self._components: dict[str, Component] = {}
        self._path_to_id: dict[str, str] = {}
        self._last_parse_results: dict[str, ParseResult] = {}
        self._lock = threading.RLock()
        self._watcher: Any | None = None
        # Recover persisted state so queries work before first scan
        self._load_persisted_state()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Gap 3 — Persistence recovery
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _load_persisted_state(self) -> None:
        """Load graph + fingerprints from SQLite. Loaded state is tagged STALE."""
        try:
            data = self._persistence.load()
        except Exception as exc:
            logger.warning("DigitalTwinService: persistence load failed: %s", exc)
            return
        if not data.get("loaded"):
            logger.info("DigitalTwinService: no persisted state — cold start")
            return

        with self._lock:
            comps: dict[str, Component] = data["components"]
            self._components = comps
            for comp in comps.values():
                self._graph.add_component(comp)
            # Restore edges from stored relationship rows.
            for rel_row in data["relationships"]:
                src = rel_row.get("source_id", "")
                tgt = rel_row.get("target_id", "")
                if self._graph.has_component(src) and self._graph.has_component(tgt):
                    try:
                        self._graph.add_relationship(Relationship(
                            id=rel_row["id"],
                            source_id=src,
                            target_id=tgt,
                            type=RelationType(rel_row.get("type", RelationType.UNKNOWN.value)),
                            confidence=float(rel_row.get("confidence", 1.0)),
                            is_verified=bool(rel_row.get("is_verified", 0)),
                            is_inferred=bool(rel_row.get("is_inferred", 0)),
                            evidence=rel_row.get("evidence", []),
                            observed_at=rel_row.get("observed_at", datetime.now(UTC)),
                        ))
                    except (KeyError, TypeError, ValueError):
                        logger.debug("DigitalTwinService: skip invalid persisted relationship", exc_info=True)
            for comp in comps.values():
                if comp.source_path:
                    self._path_to_id[comp.source_path] = comp.id
                    try:
                        resolved = str(Path(comp.source_path).resolve())
                        self._path_to_id[resolved] = comp.id
                    except OSError:
                        pass
                relative_path = comp.attributes.get("relative_path")
                if relative_path:
                    self._path_to_id[relative_path] = comp.id
            fps: dict[str, str] = data["fingerprints"]
            if fps:
                self._change_tracker.update_baseline(fps)
            self._status = DiscoveryStatus(
                is_running=False,
                total_components=len(comps),
                total_relationships=self._graph.relationship_count,
                total_files_scanned=len(fps),
            )
            logger.info(
                "DigitalTwinService: loaded %d components, %d relationships from persistence",
                len(comps), self._graph.relationship_count,
            )

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Full discovery (Gap 2 + 3 + 4)
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def discover(self) -> DiscoveryStatus:
        """Full discovery: file scan → Python AST + JS/TS tree-sitter → graph → persist."""
        t0 = time.perf_counter()
        errors: list[str] = []

        logger.info("DigitalTwinService: starting full discovery")
        try:
            files, metrics = discover_files(self._config)
        except Exception as exc:
            logger.error("DigitalTwinService: discovery failed: %s", exc)
            self._status = DiscoveryStatus(is_running=False, errors=[str(exc)])
            return self._status

        errors.extend(metrics.errors)
        current_fps = {f.relative_path: f.sha256 for f in files if f.sha256}
        changeset = self._change_tracker.compare(current_fps, scan_complete=True)
        logger.info(
            "DigitalTwinService: %d files, changes +%d ~%d -%d",
            len(files), len(changeset.created), len(changeset.modified), len(changeset.deleted),
        )

        with self._lock:
            self._rebuild_registry(files, errors)
            self._emit_change_events(changeset)
            errors.extend(self._graph.validate_integrity())

            # Persist full graph after successful rebuild (Gap 3)
            try:
                edge_dicts = [
                    {"id": d.get("id", ""), "source": u, "target": v, **d}
                    for u, v, d in self._graph.graph.edges(data=True)
                ]
                self._persistence.save(
                    components=self._components,
                    relationships=edge_dicts,
                    fingerprints=self._change_tracker.snapshot_baseline(),
                    stats={"scan_files": str(len(files))},
                )
            except Exception as exc:
                errors.append(f"persistence: {exc}")
                logger.warning("DigitalTwinService: persist failed: %s", exc)

        duration_ms = int((time.perf_counter() - t0) * 1000)
        self._status = DiscoveryStatus(
            is_running=False,
            last_scan_at=datetime.now(UTC),
            total_files_scanned=len(files),
            total_components=self._graph.component_count,
            total_relationships=self._graph.relationship_count,
            scan_duration_ms=duration_ms,
            errors=errors[:50],
            monitoring_active=bool(self._watcher and self._watcher.is_active),
        )
        self._emit_event(
            "discovery_complete",
            description=(
                f"Full discovery: {len(files)} files, "
                f"{self._graph.component_count} components, "
                f"{self._graph.relationship_count} relationships ({duration_ms}ms)"
            ),
            metadata={
                "files": len(files), "components": self._graph.component_count,
                "relationships": self._graph.relationship_count,
                "duration_ms": duration_ms, "changes": changeset.to_dict(),
            },
        )
        return self._status

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Gap 1 + 2 — Incremental patch (called by TwinWatcher)
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def patch(self, changed: list[tuple[str, str]]) -> list[PatchResult]:
        """Incrementally patch the graph for a list of changed files.

        Parameters: ``[(abs_path, change_type), ...]``
        ``change_type`` is ``"added"``, ``"modified"``, or ``"deleted"``.
        Called by TwinWatcher on every watchfiles batch.
        """
        with self._lock:
            updater = IncrementalUpdater(
                config=self._config,
                graph=self._graph,
                components=self._components,
                path_to_id=self._path_to_id,
                event_store=self._event_store,
            )
            results = updater.patch_files(changed)
            applied_results = [result for result in results if result.applied]
            errors = [error for result in results for error in result.parse_errors]
            baseline = self._change_tracker.snapshot_baseline()
            fps_delta: dict[str, str] = {}
            deleted_fingerprints: list[str] = []

            for result in applied_results:
                try:
                    relative_path = resolve_safe_path(
                        self._config.project_root, Path(result.file_path)
                    ).relative_to(self._config.project_root.resolve()).as_posix()
                except (OSError, ValueError):
                    continue
                if result.change_type == "deleted":
                    baseline.pop(relative_path, None)
                    deleted_fingerprints.append(relative_path)
                    continue
                file_component = next(
                    (
                        self._components[component_id]
                        for component_id in result.added_component_ids
                        if component_id in self._components
                        and self._components[component_id].type == ComponentType.FILE
                    ),
                    None,
                )
                if file_component and file_component.fingerprint:
                    baseline[relative_path] = file_component.fingerprint
                    fps_delta[relative_path] = file_component.fingerprint
                self._emit_event(
                    "file_change",
                    f"File {result.change_type}: {relative_path}",
                    "warn" if result.change_type == "deleted" else "info",
                    component_id=file_component.id if file_component else None,
                    metadata={"change_type": result.change_type, "path": relative_path},
                )

            touched_ids = {
                component_id
                for result in applied_results
                for component_id in (*result.removed_component_ids, *result.added_component_ids)
            }
            if applied_results:
                try:
                    existing_touched = touched_ids.intersection(self._graph.graph.nodes)
                    self._persistence.apply_patch(
                        components={
                            component_id: self._components[component_id]
                            for component_id in touched_ids
                            if component_id in self._components
                        },
                        relationships=self._graph.get_edges_for_components(existing_touched),
                        removed_component_ids=[
                            component_id
                            for result in applied_results
                            for component_id in result.removed_component_ids
                            if component_id not in self._components
                        ],
                        fingerprints=fps_delta,
                        deleted_fingerprints=deleted_fingerprints,
                        component_count=self._graph.component_count,
                        relationship_count=self._graph.relationship_count,
                    )
                    self._change_tracker.update_baseline(baseline)
                except Exception as exc:
                    errors.append(f"persistence: {exc}")
                    logger.warning("DigitalTwinService: incremental persist failed: %s", exc)

            self._status = DiscoveryStatus(
                is_running=False,
                last_scan_at=datetime.now(UTC),
                total_files_scanned=self._change_tracker.baseline_size,
                total_components=self._graph.component_count,
                total_relationships=self._graph.relationship_count,
                scan_duration_ms=sum(r.duration_ms for r in results),
                errors=errors[:50],
                monitoring_active=bool(self._watcher and self._watcher.is_active),
            )
            return results

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Gap 1 — Watcher control
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def start_watching(self, on_patch: Any = None) -> None:
        """Start the live file watcher (non-blocking background thread)."""
        if self._watcher and self._watcher.is_active:
            return
        from digital_twin.watcher import TwinWatcher
        self._watcher = TwinWatcher(
            service=self,
            on_patch=on_patch,
            config=self._config,
        )
        self._watcher.start()
        logger.info("DigitalTwinService: watcher started")

    def stop_watching(self) -> None:
        """Stop the live file watcher."""
        if self._watcher:
            self._watcher.stop()
            self._watcher = None

    def watcher_status(self) -> dict[str, Any]:
        if self._watcher:
            return self._watcher.status()
        return {"monitoring_active": False, "monitoring_error": None,
                "last_event_at": None, "total_patches": 0}

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # API query methods
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def get_component(self, component_id: str) -> Component | None:
        component_id = _validate_component_id(component_id)
        with self._lock:
            return self._components.get(component_id)

    def get_dependencies(self, component_id: str, depth: int = 1) -> list[ComponentSummary]:
        component_id = _validate_component_id(component_id)
        depth = max(1, min(depth, 10))
        with self._lock:
            ids = self._graph.get_dependencies(component_id, depth=depth)
            return [s for s in (self._to_summary(cid) for cid in ids) if s]

    def get_dependents(self, component_id: str, depth: int = 1) -> list[ComponentSummary]:
        component_id = _validate_component_id(component_id)
        depth = max(1, min(depth, 10))
        with self._lock:
            ids = self._graph.get_dependents(component_id, depth=depth)
            return [s for s in (self._to_summary(cid) for cid in ids) if s]

    def get_children(self, component_id: str) -> list[ComponentSummary]:
        component_id = _validate_component_id(component_id)
        with self._lock:
            ids = self._graph.get_children(component_id)
            return [s for s in (self._to_summary(cid) for cid in ids) if s]

    def get_component_events(
        self, component_id: str, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        component_id = _validate_component_id(component_id)
        return self._event_store.recent(component_id=component_id,
                                        limit=limit, offset=offset)

    def get_recent_events(
        self,
        limit: int = 100,
        event_type: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        return self._event_store.recent(limit=limit, event_type=event_type,
                                        severity=severity)

    def search(
        self,
        query: str,
        component_type: str | None = None,
        limit: int = 50,
    ) -> list[SearchResult]:
        query = str(query).strip()[:200]
        if not query:
            return []
        limit = max(1, min(limit, 200))
        q_lower = query.lower()
        type_filter: ComponentType | None = None
        if component_type:
            try:
                type_filter = ComponentType(component_type.lower())
            except ValueError:
                pass

        results: list[SearchResult] = []
        with self._lock:
            for comp in self._components.values():
                if type_filter and comp.type != type_filter:
                    continue
                name_lower = comp.name.lower()
                path_lower = (comp.source_path or "").lower()
                qname = comp.attributes.get("qualified_name", "").lower()
                score, field = 0.0, ""
                if name_lower == q_lower:
                    score, field = 1.0, "name"
                elif name_lower.startswith(q_lower):
                    score, field = 0.85, "name"
                elif q_lower in name_lower:
                    score, field = 0.7, "name"
                elif q_lower in qname:
                    score, field = 0.6, "qualified_name"
                elif q_lower in path_lower:
                    score, field = 0.4, "path"
                if score > 0:
                    s = self._to_summary_direct(comp)
                    if s:
                        results.append(SearchResult(component=s, score=score,
                                                     match_field=field))
        results.sort(key=lambda r: r.score, reverse=True)
        return results[:limit]

    def get_status(self) -> DiscoveryStatus:
        ws = self.watcher_status()
        # Return a copy with updated monitoring_active
        d = self._status.model_dump()
        d["monitoring_active"] = ws["monitoring_active"]
        d["monitoring_error"] = ws.get("monitoring_error")
        return DiscoveryStatus(**d)

    def get_graph_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._graph.snapshot()

    def get_change_history(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._event_store.recent(
            event_type="file_change", limit=max(1, min(limit, 500))
        )

    def get_patch_history(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._event_store.recent(
            event_type="incremental_patch", limit=max(1, min(limit, 500))
        )

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Internal: full rebuild
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _rebuild_registry(self, files: list[FileRecord], errors: list[str]) -> None:
        """Rebuild graph from scratch: Python AST + JS/TS tree-sitter (Gap 4)."""
        self._graph = DigitalTwinGraph()
        self._components = {}
        self._path_to_id = {}

        root = self._config.project_root.resolve()
        system_id = make_component_id("system", str(root), "AISS")
        self._register(Component(
            id=system_id, name="AISS", type=ComponentType.SYSTEM,
            source_path=str(root), verification_state=VerificationState.VERIFIED,
            evidence=[Evidence(source="discovery",
                               description="Project root exists", confidence=1.0)],
        ))

        # Collect JS/TS source files for tree-sitter batch
        jsts_sfs: list[Any] = []

        for f in files:
            lang = _EXT_TO_LANGUAGE.get(f.extension, "unknown")
            comp_id = make_component_id(
                "file", f.relative_path, f.relative_path.split("/")[-1]
            )
            self._path_to_id[f.path] = comp_id
            self._path_to_id[f.relative_path] = comp_id

            comp = Component(
                id=comp_id,
                name=f.relative_path.split("/")[-1],
                type=ComponentType.FILE,
                parent_id=system_id,
                source_path=f.path,
                language=lang,
                fingerprint=f.sha256 or None,
                verification_state=VerificationState.VERIFIED,
                discovery_state=_discovery_state_for_ext(f.extension),
                attributes={
                    "relative_path": f.relative_path,
                    "size_bytes": f.size_bytes,
                    "sha256": f.sha256,
                },
                evidence=[Evidence(
                    source="filesystem",
                    description=f"Discovered: {f.relative_path}",
                    confidence=1.0,
                )],
            )
            self._register(comp)
            self._add_contains(system_id, comp_id, f.relative_path)

            # Queue JS/TS for tree-sitter (Gap 4)
            if f.extension in (".js", ".ts", ".tsx", ".jsx"):
                try:
                    from registry.models import Language as SrcLang, SourceFile as SrcFile
                    lang_enum = SrcLang(lang)
                    jsts_sfs.append(SrcFile(
                        path=f.path, relative_path=f.relative_path,
                        language=lang_enum, size_bytes=f.size_bytes,
                        line_count=0, sha256=f.sha256,
                    ))
                except (ImportError, ValueError):
                    pass

        # Python AST analysis
        new_parse_results: dict[str, ParseResult] = {}
        for f in files:
            if f.extension == ".py" and f.sha256:
                result = self._analyze_python(f, errors)
                if result:
                    new_parse_results[f.relative_path] = result
                    file_id = self._path_to_id.get(f.path, "")
                    self._register_ast_nodes(result, file_id, f)

        # JS/TS tree-sitter analysis (Gap 4)
        self._analyze_jsts_batch(jsts_sfs, errors)

        # Import edges
        self._build_import_edges(new_parse_results)
        self._last_parse_results = new_parse_results

    def _analyze_jsts_batch(self, source_files: list[Any], errors: list[str]) -> None:
        """Parse JS/TS/TSX files with existing FeatureDiscovery (tree-sitter)."""
        if not source_files:
            return
        try:
            from discovery.feature_discovery import FeatureDiscovery
        except ImportError as exc:
            errors.append(f"FeatureDiscovery unavailable: {exc}")
            return

        discovery = FeatureDiscovery()
        for sf in source_files:
            try:
                funcs, classes, imports = discovery.parse_file(sf)
            except Exception as exc:
                errors.append(f"tree-sitter {sf.relative_path}: {exc}")
                continue

            file_id = (self._path_to_id.get(sf.path)
                       or self._path_to_id.get(sf.relative_path))
            if not file_id:
                continue

            file_component = self._components.get(file_id)
            if file_component:
                file_component.discovery_state = DiscoveryState.ANALYZED
                file_component.last_observed = datetime.now(UTC)
                file_component.last_verified = datetime.now(UTC)
                self._register(file_component)

            lang = sf.language.value
            # Register classes
            class_id_map: dict[str, str] = {}
            for cls in classes:
                comp_id = make_component_id(
                    ComponentType.CLASS.value, sf.relative_path, cls.name
                )
                class_id_map[cls.name] = comp_id
                self._register(Component(
                    id=comp_id, name=cls.name, type=ComponentType.CLASS,
                    parent_id=file_id, source_path=sf.path,
                    line_start=cls.start_line, line_end=cls.end_line, language=lang,
                    verification_state=VerificationState.VERIFIED,
                    discovery_state=DiscoveryState.ANALYZED,
                    attributes={"methods": cls.methods, "super_class": cls.super_class,
                                "is_exported": cls.is_exported, "source": "tree_sitter"},
                    evidence=[Evidence(source="tree_sitter",
                                       description=f"Class {cls.name} in {sf.relative_path}",
                                       confidence=1.0)],
                ))
                self._add_contains(file_id, comp_id, cls.name)

            # Register functions / methods
            for fn in funcs:
                parent_id = file_id
                containing_classes = [
                    (cls, class_id_map[cls.name])
                    for cls in classes
                    if cls.start_line <= fn.start_line <= cls.end_line
                ]
                if containing_classes:
                    _, parent_id = min(
                        containing_classes,
                        key=lambda item: item[0].end_line - item[0].start_line,
                    )
                comp_id = make_component_id(
                    ComponentType.FUNCTION.value, sf.relative_path,
                    f"{fn.name}:{fn.start_line}"
                )
                self._register(Component(
                    id=comp_id, name=fn.name, type=ComponentType.FUNCTION,
                    parent_id=parent_id, source_path=sf.path,
                    line_start=fn.start_line, line_end=fn.end_line, language=lang,
                    verification_state=VerificationState.VERIFIED,
                    discovery_state=DiscoveryState.ANALYZED,
                    attributes={"feature_type": fn.feature_type.value,
                                "is_async": fn.is_async, "is_exported": fn.is_exported,
                                "parameters": fn.parameters, "source": "tree_sitter"},
                    evidence=[Evidence(source="tree_sitter",
                                       description=f"Function {fn.name} in {sf.relative_path}",
                                       confidence=1.0)],
                ))
                self._add_contains(parent_id, comp_id, fn.name)

            for imp in imports:
                resolved_path = resolve_jsts_import(
                    imp.module, Path(sf.path).parent, self._config.project_root
                )
                target_id = self._path_to_id.get(resolved_path or "")
                if not target_id or target_id == file_id:
                    continue
                try:
                    self._graph.add_relationship(Relationship(
                        id=make_relationship_id(file_id, target_id, "imports", imp.line),
                        source_id=file_id,
                        target_id=target_id,
                        type=RelationType.IMPORTS,
                        is_verified=True,
                        confidence=0.85,
                        evidence=[Evidence(
                            source="tree_sitter",
                            description=f"import {imp.module!r} at line {imp.line}",
                            confidence=0.85,
                            details={"line": imp.line, "is_resolved": True},
                        )],
                    ))
                except Exception:
                    pass

    def _analyze_python(
        self, file: FileRecord, errors: list[str]
    ) -> "ParseResult | None":
        try:
            path = Path(file.path)
            resolve_safe_path(self._config.project_root, path)
            source = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError) as exc:
            errors.append(f"read error {file.relative_path}: {exc}")
            return None
        result = analyze_python_file(file.path, source)
        if result.status == "parse_error":
            errors.append(f"parse error {file.relative_path}: {result.error}")
            self._emit_event(
                "parse_error",
                description=f"Syntax error: {file.relative_path}: {result.error}",
                severity="warn",
                metadata={"file": file.relative_path, "error": result.error},
            )
        return result

    def _register_ast_nodes(
        self, result: "ParseResult", file_comp_id: str, file: FileRecord
    ) -> None:
        if result.status != "analyzed":
            return
        for node in result.nodes:
            if node.kind == "class":
                comp_type, parent_id = ComponentType.CLASS, file_comp_id
            elif node.kind in ("function", "method"):
                comp_type = ComponentType.FUNCTION
                parent_id = self._find_parent_class(file_comp_id, node.parent, result)
            else:
                continue
            comp_id = make_component_id(
                comp_type.value, file.relative_path, node.qualified_name
            )
            self._register(Component(
                id=comp_id, name=node.name, type=comp_type,
                parent_id=parent_id, source_path=file.path,
                line_start=node.line_start, line_end=node.line_end, language="python",
                verification_state=VerificationState.VERIFIED,
                attributes={
                    "qualified_name": node.qualified_name,
                    "is_async": node.is_async,
                    "decorators": node.decorators,
                    "docstring": node.docstring,
                    "kind": node.kind,
                },
                evidence=[Evidence(source="python_ast",
                                   description=f"AST parse: {file.relative_path}",
                                   confidence=1.0)],
            ))
            self._add_contains(parent_id, comp_id, node.qualified_name)

    def _find_parent_class(
        self, file_comp_id: str, parent_qname: str | None, result: "ParseResult"
    ) -> str:
        if not parent_qname:
            return file_comp_id
        try:
            relative_path = Path(result.path).resolve().relative_to(
                self._config.project_root.resolve()
            ).as_posix()
        except (OSError, ValueError):
            relative_path = Path(result.path).name
        for node in result.nodes:
            if node.kind == "class" and node.qualified_name == parent_qname:
                class_id = make_component_id(
                    "class", relative_path, node.qualified_name
                )
                if class_id in self._components:
                    return class_id
        return file_comp_id

    def _build_import_edges(
        self, parse_results: dict[str, "ParseResult"]
    ) -> None:
        pkg_map = build_python_module_map(self._path_to_id)
        for rel_path, result in parse_results.items():
            if result.status != "analyzed":
                continue
            src_id = self._path_to_id.get(rel_path)
            if not src_id:
                continue
            for imp in result.imports:
                tgt_id = resolve_python_import(rel_path, imp, pkg_map)
                if (tgt_id and tgt_id != src_id
                        and self._graph.has_component(tgt_id)):
                    rel_id = make_relationship_id(src_id, tgt_id, "imports", imp.line)
                    try:
                        self._graph.add_relationship(Relationship(
                            id=rel_id, source_id=src_id, target_id=tgt_id,
                            type=RelationType.IMPORTS, is_verified=True, confidence=0.9,
                            evidence=[Evidence(
                                source="python_ast",
                                description=f"import {imp.module!r} at line {imp.line}",
                                confidence=0.9,
                                details={"line": imp.line, "level": imp.level},
                            )],
                        ))
                    except Exception:
                        pass

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Shared internal helpers
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    def _register(self, comp: Component) -> None:
        self._components[comp.id] = comp
        self._graph.add_component(comp)

    def _add_contains(self, parent_id: str, child_id: str, label: str) -> None:
        if not (self._graph.has_component(parent_id)
                and self._graph.has_component(child_id)):
            return
        rel_id = make_relationship_id(parent_id, child_id, "contains")
        try:
            self._graph.add_relationship(Relationship(
                id=rel_id, source_id=parent_id, target_id=child_id,
                type=RelationType.CONTAINS, is_verified=True, confidence=1.0,
                evidence=[Evidence(source="discovery",
                                   description=f"contains {label}", confidence=1.0)],
            ))
        except Exception:
            pass

    def _to_summary(self, component_id: str) -> ComponentSummary | None:
        comp = self._components.get(component_id)
        return self._to_summary_direct(comp) if comp else None

    @staticmethod
    def _to_summary_direct(comp: Component | None) -> ComponentSummary | None:
        if comp is None:
            return None
        return ComponentSummary(
            id=comp.id, name=comp.name, type=comp.type, parent_id=comp.parent_id,
            source_path=comp.source_path, language=comp.language,
            runtime_state=comp.runtime_state, health_state=comp.health_state,
            verification_state=comp.verification_state,
            last_discovered=comp.last_discovered,
        )

    def _emit_event(
        self,
        event_type: str,
        description: str = "",
        severity: str = "info",
        component_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        event = TwinEvent(
            id=str(uuid.uuid4()), event_type=event_type,
            component_id=component_id, severity=severity,
            description=description, metadata=metadata or {},
        )
        try:
            self._event_store.append(event)
        except Exception as exc:
            logger.debug("DigitalTwinService: event store failed: %s", exc)

    def _emit_change_events(self, changeset: ChangeSet) -> None:
        cap = 200
        for path in changeset.created[:cap]:
            self._emit_event("file_change", f"File created: {path}", "info",
                             component_id=self._path_to_id.get(path),
                             metadata={"change_type": "created", "path": path})
        for path in changeset.modified[:cap]:
            self._emit_event("file_change", f"File modified: {path}", "info",
                             component_id=self._path_to_id.get(path),
                             metadata={"change_type": "modified", "path": path})
        for path in changeset.deleted[:cap]:
            self._emit_event("file_change", f"File deleted: {path}", "warn",
                             metadata={"change_type": "deleted", "path": path})


# ── Module-level singleton ─────────────────────────────────────────────────────

_service: DigitalTwinService | None = None


def get_service() -> DigitalTwinService:
    """Return the process-level DigitalTwinService, creating it on first call."""
    global _service
    if _service is None:
        _service = DigitalTwinService()
    return _service


def reset_service() -> None:
    """Reset the singleton — used in tests to prevent cross-module contamination."""
    global _service
    _service = None
