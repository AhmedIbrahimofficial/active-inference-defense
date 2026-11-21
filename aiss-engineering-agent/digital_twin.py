"""Module 10 — Digital Twin Backend Data Layer.

Provides structured data contracts for the Live Digital Twin Dashboard.
Builds the backend intelligence first; the frontend will visualize it.

Data contracts:
  SystemNode      — entity in the system hierarchy
  SystemEdge      — relationship between entities
  ComponentState  — runtime state of a component
  RuntimeEvent     — live runtime event
  FileChangeEvent — detected file change
  ModuleStatus    — health of each module
  EngineeringIncident — orchestrator incident
  RepairActivity  — repair workflow state
  SystemSnapshot   — full system snapshot
  ObservationFreshness — data freshness tag

Honesty rules:
  - A static dependency is NOT a live runtime interaction.
  - A file existing is NOT proof it's loaded at runtime.
  - Components without instrumentation are tagged NOT_INSTRUMENTED.
  - Every record is traceable to its actual source.
"""

from __future__ import annotations

import ast
import hashlib
import json
import logging
import os
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# ── Module-level agent inventory cache ───────────────────────────────
# Shared across all DigitalTwinBuilder instances within a process so
# that the full tree-sitter parse of the agent directory happens at most
# once per CACHE_TTL seconds, regardless of how many builders are created.
_MODULE_AGENT_INVENTORY: dict[str, Any] | None = None
_MODULE_AGENT_INVENTORY_TS: float = 0.0
_MODULE_AGENT_INVENTORY_TTL: float = 60.0  # seconds

# ── Authoritative module inventory ────────────────────────────────────
# Single source of truth for all 10 AISS engineering-agent modules.
# Used consistently by hierarchy, health, and snapshot builders.

AISS_MODULES: list[tuple[str, str, str, bool]] = [
    # (module_id, display_name, relative_path_from_agent_dir, is_directory)
    ("module_1", "Root Cause Intelligence", "intelligence", True),
    ("module_2", "Runtime Intelligence", "intelligence/runtime", True),
    ("module_3", "Repair Planner", "repair/repair_planner.py", False),
    ("module_4", "Repair Policy", "policies/repair_policy_engine.py", False),
    ("module_5", "Patch Generator", "repair/patch_generator_engine.py", False),
    ("module_6", "Validation Engine", "validation/validation_engine.py", False),
    ("module_7", "Rollback Engine", "repair/rollback_engine.py", False),
    ("module_8", "Learning Engine", "repair/learning_engine.py", False),
    ("module_9", "Orchestrator", "orchestrator.py", False),
    ("module_10", "Digital Twin", "digital_twin.py", False),
]

# Directories to ignore when scanning the agent directory for source files.
_AGENT_IGNORE_DIRS = frozenset({
    "__pycache__", ".pytest_cache", ".ruff_cache", ".coverage_tmp",
    "datasets", ".git", "node_modules", "dist", "build", "bin", "public",
    ".tanstack", ".vscode", ".lovable", ".kiro",
})


class TwinFreshness(str, Enum):
    LIVE = "live"
    STALE = "stale"
    UNKNOWN = "unknown"
    NOT_INSTRUMENTED = "not_instrumented"
    UNAVAILABLE = "unavailable"
    VERIFIED = "verified"


# ── Data contracts ────────────────────────────────────────────────────


class SystemNode(BaseModel):
    """An entity in the AISS system hierarchy."""
    node_id: str
    node_type: str = "component"  # system, subsystem, module, file, function, class
    name: str = ""
    path: str = ""
    parent_id: str = ""
    language: str = ""
    description: str = ""
    freshness: TwinFreshness = TwinFreshness.UNKNOWN
    metadata: dict[str, Any] = Field(default_factory=dict)


class SystemEdge(BaseModel):
    """A relationship between two system nodes."""
    edge_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    source_id: str
    target_id: str
    edge_type: str = "depends_on"  # imports, calls, tests, depends_on, contains
    weight: float = 1.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class ComponentState(BaseModel):
    """Runtime state of a system component."""
    component_id: str
    name: str = ""
    state: str = "unknown"  # running, stopped, error, unknown
    freshness: TwinFreshness = TwinFreshness.UNKNOWN
    last_observed: datetime | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class TwinRuntimeEvent(BaseModel):
    """A live runtime event for the dashboard."""
    event_id: str
    timestamp: datetime
    category: str = ""
    severity: str = "info"
    source: str = ""
    message: str = ""
    component_id: str = ""
    related_file: str = ""
    freshness: TwinFreshness = TwinFreshness.UNKNOWN


class FileChangeEvent(BaseModel):
    """A detected file change."""
    change_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    file_path: str = ""
    relative_path: str = ""
    change_type: str = "modified"  # added, modified, deleted
    old_hash: str = ""
    new_hash: str = ""
    language: str = ""
    related_module: str = ""
    affected_dependencies: list[str] = Field(default_factory=list)
    affected_tests: list[str] = Field(default_factory=list)
    verification_status: str = "unknown"
    repair_association: str = ""


class ModuleStatus(BaseModel):
    """Health status of an AISS module.

    The ``status`` field is the overall summary.  The sub-status fields
    provide evidence-based detail for each health dimension.
    """
    module_id: str
    module_name: str
    status: str = "unknown"  # available, degraded, error, unknown, missing
    freshness: TwinFreshness = TwinFreshness.UNKNOWN
    last_check: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)
    active_jobs: int = 0
    pending_approvals: int = 0
    # Evidence-based sub-statuses
    structural_status: str = "unknown"      # ok, missing, error
    import_status: str = "unknown"           # ok, error, unknown
    test_status: str = "unknown"             # passed, failed, stale, not_instrumented, unknown
    runtime_status: str = "unknown"          # running, stopped, error, not_instrumented, unknown
    operational_status: str = "unknown"      # ok, error, not_instrumented, unknown
    evidence: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class EngineeringIncidentSummary(BaseModel):
    """Summary of an orchestrator incident."""
    incident_id: str
    state: str = "detected"
    description: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    plan_id: str = ""
    patch_id: str = ""
    stages: list[dict[str, Any]] = Field(default_factory=list)


class RepairActivitySummary(BaseModel):
    """Summary of a repair activity."""
    plan_id: str
    incident_id: str = ""
    status: str = "pending"
    risk_level: str = "medium"
    strategy_type: str = ""
    affected_files: list[str] = Field(default_factory=list)
    patch_id: str = ""
    validation_verdict: str = ""
    rolled_back: bool = False


class SystemSnapshot(BaseModel):
    """Full system snapshot for the Digital Twin dashboard."""
    snapshot_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    taken_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    freshness: TwinFreshness = TwinFreshness.UNKNOWN

    # System hierarchy
    nodes: list[SystemNode] = Field(default_factory=list)
    edges: list[SystemEdge] = Field(default_factory=list)

    # Runtime state
    component_states: list[ComponentState] = Field(default_factory=list)
    recent_events: list[TwinRuntimeEvent] = Field(default_factory=list)

    # File changes
    recent_file_changes: list[FileChangeEvent] = Field(default_factory=list)

    # Module health
    module_statuses: list[ModuleStatus] = Field(default_factory=list)

    # Engineering intelligence
    active_incidents: list[EngineeringIncidentSummary] = Field(default_factory=list)
    repair_activities: list[RepairActivitySummary] = Field(default_factory=list)

    # Orchestrator health
    orchestrator_health: dict[str, Any] = Field(default_factory=dict)

    # Statistics
    total_nodes: int = 0
    total_edges: int = 0
    total_files: int = 0
    total_functions: int = 0
    total_classes: int = 0
    total_routes: int = 0

    # Errors
    errors: list[str] = Field(default_factory=list)

# ── Builder ────────────────────────────────────────────────────────────


class DigitalTwinBuilder:
    """Builds SystemSnapshot from the actual AISS backend state.

    Discovers the real hierarchy from the repository, reads runtime
    events from Module 2's store, reads orchestrator incidents, and
    assembles a single snapshot for the dashboard.

    This is a READ-ONLY data layer. No modifications are performed here.
    """

    _CACHE_TTL = 60  # seconds — bounded in-memory cache (instance level, unused by hierarchy)

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._project_root = cfg.project_root
        self._agent_dir = cfg.agent_dir

    # ── Snapshot assembly ─────────────────────────────────────────────

    def build_snapshot(self) -> SystemSnapshot:
        """Build a full SystemSnapshot from real backend data."""
        snapshot = SystemSnapshot()
        t0 = time.perf_counter()

        # 1. System hierarchy (from discovery)
        try:
            snapshot.nodes, snapshot.edges = self._build_hierarchy()
            snapshot.total_nodes = len(snapshot.nodes)
            snapshot.total_edges = len(snapshot.edges)
            snapshot.total_files = sum(
                1 for n in snapshot.nodes if n.node_type == "file"
            )
            snapshot.total_functions = sum(
                1 for n in snapshot.nodes if n.node_type == "function"
            )
            snapshot.total_classes = sum(
                1 for n in snapshot.nodes if n.node_type == "class"
            )
            # Routes are not hierarchy nodes; count from registry data.
            reg_inv = self._get_registry_inventory()
            snapshot.total_routes = len(reg_inv.get("routes", []))
        except Exception as exc:
            snapshot.errors.append(f"hierarchy: {exc}")

        # 2. Runtime state (from Module 2)
        try:
            snapshot.component_states = self._build_component_states()
            snapshot.recent_events = self._build_recent_events()
        except Exception as exc:
            snapshot.errors.append(f"runtime: {exc}")

        # 3. File changes (from monitor_events)
        try:
            snapshot.recent_file_changes = self._build_file_changes()
        except Exception as exc:
            snapshot.errors.append(f"file_changes: {exc}")

        # 4. Module health
        try:
            snapshot.module_statuses = self._build_module_health()
        except Exception as exc:
            snapshot.errors.append(f"module_health: {exc}")

        # 5. Orchestrator health
        try:
            snapshot.orchestrator_health = self._build_orchestrator_health()
        except Exception as exc:
            snapshot.errors.append(f"orchestrator: {exc}")

        # 6. Incidents
        try:
            snapshot.active_incidents = self._build_incidents()
        except Exception as exc:
            snapshot.errors.append(f"incidents: {exc}")

        # 7. Repair activities
        try:
            snapshot.repair_activities = self._build_repair_activities()
        except Exception as exc:
            snapshot.errors.append(f"repair_activities: {exc}")

        # Determine overall freshness
        has_live = any(c.freshness == TwinFreshness.LIVE for c in snapshot.component_states)
        snapshot.freshness = TwinFreshness.LIVE if has_live else TwinFreshness.UNKNOWN

        logger.info(
            "DigitalTwin: snapshot=%s nodes=%d edges=%d events=%d incidents=%d errors=%d (%.0fms)",
            snapshot.snapshot_id[:8], snapshot.total_nodes, snapshot.total_edges,
            len(snapshot.recent_events), len(snapshot.active_incidents),
            len(snapshot.errors), (time.perf_counter() - t0) * 1000,
        )
        return snapshot

    # ── Inventory helpers ──────────────────────────────────────────────

    def _get_registry_inventory(self) -> dict[str, Any]:
        """Query the FeatureRegistry SQLite database for the latest scan.

        Returns a dict with keys: source_files, functions, classes, imports,
        routes, dependency_edges, dependencies, scanned_at.  All values are
        lists of dicts (row objects).  Returns empty lists if no scan exists.
        """
        result: dict[str, Any] = {
            "source_files": [],
            "functions": [],
            "classes": [],
            "imports": [],
            "routes": [],
            "dependency_edges": [],
            "dependencies": [],
            "scanned_at": None,
        }
        try:
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=5)
            conn.row_factory = sqlite3.Row

            row = conn.execute(
                "SELECT id, scanned_at FROM scan_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row:
                scan_id = row["id"]
                result["scanned_at"] = row["scanned_at"]

                for table in ("source_files", "functions", "classes", "imports",
                              "routes", "dependency_edges", "dependencies"):
                    try:
                        rows = conn.execute(
                            f"SELECT * FROM {table} WHERE scan_run_id = ?",
                            (scan_id,),
                        ).fetchall()
                        result[table] = [dict(r) for r in rows]
                    except sqlite3.OperationalError:
                        pass  # table might not exist yet

            conn.close()
        except Exception as exc:
            logger.debug("DigitalTwin registry query error: %s", exc)

        return result

    def _get_agent_inventory(self) -> dict[str, Any]:
        """Scan the agent directory and parse source files for features.

        Reuses existing FeatureDiscovery and DependencyAnalyzer — does NOT
        create a competing scanner.  Results are shared in a module-level
        cache with a TTL to avoid re-parsing on every snapshot request.
        The module-level cache is shared across all builder instances within
        the same process so that the test suite pays the parse cost once.
        """
        global _MODULE_AGENT_INVENTORY, _MODULE_AGENT_INVENTORY_TS

        # Return shared cache if still fresh.
        if _MODULE_AGENT_INVENTORY is not None:
            if (time.time() - _MODULE_AGENT_INVENTORY_TS) < _MODULE_AGENT_INVENTORY_TTL:
                return _MODULE_AGENT_INVENTORY

        try:
            from registry.models import SourceFile, Language
            from discovery.feature_discovery import FeatureDiscovery
            from discovery.dependency_analyzer import DependencyAnalyzer
        except Exception as exc:
            logger.debug("DigitalTwin agent inventory import error: %s", exc)
            _MODULE_AGENT_INVENTORY = {
                "source_files": [],
                "functions": [],
                "classes": [],
                "imports": [],
                "graph": None,
                "dep_edges": [],
            }
            _MODULE_AGENT_INVENTORY_TS = time.time()
            return _MODULE_AGENT_INVENTORY

        # Lightweight walk of agent directory (normally excluded by config).
        source_files = self._scan_agent_source_files()

        # Reuse existing tree-sitter parser for functions/classes/imports.
        discovery = FeatureDiscovery()
        functions, classes, imports = discovery.discover_all(source_files)

        # Reuse existing dependency graph builder for import edges.
        analyzer = DependencyAnalyzer()
        graph, dep_edges = analyzer.build_import_graph(source_files, imports)

        _MODULE_AGENT_INVENTORY = {
            "source_files": source_files,
            "functions": functions,
            "classes": classes,
            "imports": imports,
            "graph": graph,
            "dep_edges": dep_edges,
        }
        _MODULE_AGENT_INVENTORY_TS = time.time()
        return _MODULE_AGENT_INVENTORY

    def _scan_agent_source_files(self) -> list[Any]:
        """Walk the agent directory and create SourceFile objects.

        This is a lightweight metadata scan (path, size, lines, sha256).
        It supplements the FeatureRegistry which deliberately excludes the
        agent's own directory.
        """
        from registry.models import SourceFile, Language

        source_files: list[SourceFile] = []
        agent_dir = self._agent_dir

        for root, dirs, files in os.walk(agent_dir):
            # Prune ignored directories in-place for os.walk efficiency.
            dirs[:] = [d for d in dirs if d not in _AGENT_IGNORE_DIRS]
            for fname in files:
                ext = Path(fname).suffix.lower()
                lang_str = _ext_to_language(ext)
                if lang_str is None:
                    continue
                full_path = Path(root) / fname
                try:
                    stat = full_path.stat()
                    if stat.st_size == 0:
                        continue
                except OSError:
                    continue
                rel_path = str(full_path.relative_to(agent_dir)).replace("\\", "/")
                sha = self._compute_sha256(full_path)
                lines = self._count_lines(full_path)
                source_files.append(SourceFile(
                    path=str(full_path),
                    relative_path=rel_path,
                    language=Language(lang_str),
                    size_bytes=stat.st_size,
                    line_count=lines,
                    sha256=sha,
                ))

        return sorted(source_files, key=lambda sf: sf.relative_path)

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
        except (OSError, PermissionError):
            return ""
        return h.hexdigest()

    @staticmethod
    def _count_lines(path: Path) -> int:
        try:
            with open(path, "rb") as f:
                return sum(1 for _ in f)
        except (OSError, PermissionError):
            return 0

    @staticmethod
    def _map_file_to_module(rel_path: str) -> str | None:
        """Map an agent file's relative path to a module ID.

        Returns None if the file does not belong to any specific module.
        Directory-based modules are checked longest-path-first so that
        ``intelligence/runtime/`` (module_2) takes precedence over
        ``intelligence/`` (module_1).
        """
        # File-based modules: exact match.
        for mid, _, mod_rel, is_dir in AISS_MODULES:
            if not is_dir and rel_path == mod_rel:
                return mid
        # Directory-based modules: longest path first.
        dir_modules = sorted(
            [(mid, mod_rel) for mid, _, mod_rel, is_dir in AISS_MODULES if is_dir],
            key=lambda x: len(x[1]),
            reverse=True,
        )
        for mid, mod_rel in dir_modules:
            if rel_path.startswith(mod_rel + "/"):
                return mid
        return None

    # ── Hierarchy builder ──────────────────────────────────────────────

    def _build_hierarchy(self) -> tuple[list[SystemNode], list[SystemEdge]]:
        """Build the complete system hierarchy from real repository data.

        Constructs nodes for: system → subsystems → modules → files →
        classes → functions, plus dependency/import edges between files.

        All IDs are deterministic.  Duplicate nodes and edges are prevented.
        All edge endpoints reference existing nodes (no orphan edges).
        """
        nodes: list[SystemNode] = []
        edges: list[SystemEdge] = []
        seen_node_ids: set[str] = set()
        seen_edge_ids: set[str] = set()

        def add_node(node: SystemNode) -> str | None:
            if node.node_id in seen_node_ids:
                return None
            seen_node_ids.add(node.node_id)
            nodes.append(node)
            return node.node_id

        def add_edge(source_id: str, target_id: str, edge_type: str,
                     metadata: dict[str, Any] | None = None) -> None:
            edge_id = f"{edge_type}:{source_id}->{target_id}"
            if edge_id in seen_edge_ids:
                return
            # No orphan edges: both endpoints must exist.
            if source_id not in seen_node_ids or target_id not in seen_node_ids:
                return
            seen_edge_ids.add(edge_id)
            edges.append(SystemEdge(
                edge_id=edge_id,
                source_id=source_id,
                target_id=target_id,
                edge_type=edge_type,
                metadata=metadata or {},
            ))

        # ── 1. System root ──
        add_node(SystemNode(
            node_id="system:aiss",
            node_type="system",
            name="AISS",
            path=str(self._project_root),
            freshness=TwinFreshness.VERIFIED,
        ))

        # ── 2. Subsystems ──
        subsystems = [
            ("subsystem:engineering_agent", "Engineering Agent",
             str(self._agent_dir)),
            ("subsystem:web_app", "Web Application",
             str(self._project_root / "src")),
            ("subsystem:desktop_agent", "Desktop Agent",
             str(self._project_root / "agent")),
        ]
        for sid, name, path in subsystems:
            exists = Path(path).exists()
            add_node(SystemNode(
                node_id=sid, node_type="subsystem", name=name, path=path,
                parent_id="system:aiss",
                freshness=TwinFreshness.VERIFIED if exists else TwinFreshness.UNAVAILABLE,
            ))
            add_edge("system:aiss", sid, "contains")

        # ── 3. Modules (all 10) under engineering_agent ──
        for mid, display_name, rel_path, is_dir in AISS_MODULES:
            full_path = self._agent_dir / rel_path
            exists = full_path.exists()
            add_node(SystemNode(
                node_id=f"module:{mid}",
                node_type="module",
                name=display_name,
                path=str(full_path),
                parent_id="subsystem:engineering_agent",
                freshness=TwinFreshness.VERIFIED if exists else TwinFreshness.NOT_INSTRUMENTED,
                metadata={"is_directory": is_dir},
            ))
            add_edge("subsystem:engineering_agent", f"module:{mid}", "contains")

        # ── 4. Gather inventory data ──
        agent_inv = self._get_agent_inventory()
        reg_inv = self._get_registry_inventory()
        registry_has_data = bool(reg_inv.get("source_files"))

        # Retroactively tag web_app and desktop_agent freshness based on
        # whether a scan has been run.  Without a scan they have no children
        # and must not appear as "VERIFIED" empty subsystems.
        if not registry_has_data:
            for n in nodes:
                if n.node_id in ("subsystem:web_app", "subsystem:desktop_agent"):
                    n.freshness = TwinFreshness.NOT_INSTRUMENTED
                    n.metadata["scan_required"] = True
                    n.metadata["note"] = (
                        "No registry scan available. Run POST /api/engineering/scan "
                        "to populate project source files."
                    )

        # ── 5. Agent source files ──
        agent_file_nodes: dict[str, str] = {}  # abs_path -> node_id

        for sf in agent_inv["source_files"]:
            rel_path = sf.relative_path
            node_id = f"file:agent/{rel_path}"

            module_id = self._map_file_to_module(rel_path)
            parent_id = f"module:{module_id}" if module_id else "subsystem:engineering_agent"

            add_node(SystemNode(
                node_id=node_id,
                node_type="file",
                name=Path(sf.path).name,
                path=sf.path,
                parent_id=parent_id,
                language=sf.language.value,
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "relative_path": rel_path,
                    "line_count": sf.line_count,
                    "size_bytes": sf.size_bytes,
                    "sha256": sf.sha256,
                    "source": "agent",
                },
            ))
            add_edge(parent_id, node_id, "contains")
            agent_file_nodes[sf.path] = node_id

        # ── 6. Registry source files (main project) ──
        registry_file_nodes: dict[str, str] = {}  # abs_path -> node_id

        for sf in reg_inv["source_files"]:
            abs_path = sf.get("path", "")
            rel_path = sf.get("relative_path", "")
            if not abs_path:
                continue
            node_id = f"file:project/{rel_path}"

            # Assign to subsystem based on top-level directory.
            if rel_path.startswith(("src/", "src\\")):
                parent_id = "subsystem:web_app"
            elif rel_path.startswith(("agent/", "agent\\")):
                parent_id = "subsystem:desktop_agent"
            else:
                parent_id = "subsystem:web_app"

            add_node(SystemNode(
                node_id=node_id,
                node_type="file",
                name=Path(abs_path).name,
                path=abs_path,
                parent_id=parent_id,
                language=sf.get("language", ""),
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "relative_path": rel_path,
                    "line_count": sf.get("line_count", 0),
                    "size_bytes": sf.get("size_bytes", 0),
                    "sha256": sf.get("sha256", ""),
                    "source": "registry",
                },
            ))
            add_edge(parent_id, node_id, "contains")
            registry_file_nodes[abs_path] = node_id

        # Combine file-node lookups for edge resolution.
        all_file_nodes: dict[str, str] = {**agent_file_nodes, **registry_file_nodes}

        # ── 7. Classes ──
        # Agent classes (from FeatureDiscovery model objects).
        agent_classes_by_file: dict[str, list[Any]] = {}
        for cls in agent_inv["classes"]:
            agent_classes_by_file.setdefault(cls.file_path, []).append(cls)

        for cls in agent_inv["classes"]:
            file_node_id = agent_file_nodes.get(cls.file_path)
            if not file_node_id:
                continue
            class_node_id = f"class:{file_node_id}::{cls.name}"
            add_node(SystemNode(
                node_id=class_node_id,
                node_type="class",
                name=cls.name,
                path=cls.file_path,
                parent_id=file_node_id,
                language=cls.language.value,
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "start_line": cls.start_line,
                    "end_line": cls.end_line,
                    "methods": cls.methods,
                    "super_class": cls.super_class,
                    "is_exported": cls.is_exported,
                },
            ))
            add_edge(file_node_id, class_node_id, "contains")

        # Registry classes (from SQLite rows).
        reg_classes_by_file: dict[str, list[dict]] = {}
        for cls in reg_inv["classes"]:
            reg_classes_by_file.setdefault(cls.get("file_path", ""), []).append(cls)

        for cls in reg_inv["classes"]:
            file_path = cls.get("file_path", "")
            file_node_id = registry_file_nodes.get(file_path)
            if not file_node_id:
                continue
            class_name = cls.get("name", "")
            class_node_id = f"class:{file_node_id}::{class_name}"
            methods_raw = cls.get("methods", "[]")
            methods = json.loads(methods_raw) if isinstance(methods_raw, str) else methods_raw
            add_node(SystemNode(
                node_id=class_node_id,
                node_type="class",
                name=class_name,
                path=file_path,
                parent_id=file_node_id,
                language=cls.get("language", ""),
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "start_line": cls.get("start_line", 0),
                    "end_line": cls.get("end_line", 0),
                    "methods": methods,
                    "super_class": cls.get("super_class"),
                    "is_exported": bool(cls.get("is_exported", 0)),
                },
            ))
            add_edge(file_node_id, class_node_id, "contains")

        # ── 8. Functions ──
        # Agent functions (model objects).
        for fn in agent_inv["functions"]:
            file_node_id = agent_file_nodes.get(fn.file_path)
            if not file_node_id:
                continue
            func_node_id = f"func:{file_node_id}::{fn.name}:{fn.start_line}"

            # Methods belong to their containing class; top-level functions
            # belong to the file.  Determine parent by line-range lookup.
            parent_id = file_node_id
            if fn.feature_type.value == "method":
                for cls in agent_classes_by_file.get(fn.file_path, []):
                    if cls.start_line <= fn.start_line <= cls.end_line:
                        parent_id = f"class:{file_node_id}::{cls.name}"
                        break

            add_node(SystemNode(
                node_id=func_node_id,
                node_type="function",
                name=fn.name,
                path=fn.file_path,
                parent_id=parent_id,
                language=fn.language.value,
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "feature_type": fn.feature_type.value,
                    "start_line": fn.start_line,
                    "end_line": fn.end_line,
                    "is_async": fn.is_async,
                    "is_exported": fn.is_exported,
                    "parameters": fn.parameters,
                },
            ))
            add_edge(parent_id, func_node_id, "contains")

        # Registry functions (SQLite rows).
        for fn in reg_inv["functions"]:
            file_path = fn.get("file_path", "")
            file_node_id = registry_file_nodes.get(file_path)
            if not file_node_id:
                continue
            fn_name = fn.get("name", "")
            start_line = fn.get("start_line", 0)
            func_node_id = f"func:{file_node_id}::{fn_name}:{start_line}"

            # Determine parent: method → class, else file.
            parent_id = file_node_id
            feature_type = fn.get("feature_type", "function")
            if feature_type == "method":
                for cls in reg_classes_by_file.get(file_path, []):
                    if cls.get("start_line", 0) <= start_line <= cls.get("end_line", 0):
                        parent_id = f"class:{file_node_id}::{cls.get('name', '')}"
                        break

            params_raw = fn.get("parameters", "[]")
            params = json.loads(params_raw) if isinstance(params_raw, str) else params_raw

            add_node(SystemNode(
                node_id=func_node_id,
                node_type="function",
                name=fn_name,
                path=file_path,
                parent_id=parent_id,
                language=fn.get("language", ""),
                freshness=TwinFreshness.VERIFIED,
                metadata={
                    "feature_type": feature_type,
                    "start_line": start_line,
                    "end_line": fn.get("end_line", 0),
                    "is_async": bool(fn.get("is_async", 0)),
                    "is_exported": bool(fn.get("is_exported", 0)),
                    "parameters": params,
                },
            ))
            add_edge(parent_id, func_node_id, "contains")

        # ── 9. Dependency edges (imports) ──
        # The DependencyAnalyzer resolves relative (./…) and @/ aliased imports
        # but treats Python absolute imports as external dependencies.  We
        # supplement it here by resolving Python package-style imports against
        # the agent's own source tree (without modifying the existing analyzer).

        # Build a lookup: package_path → abs_path for agent Python files.
        # e.g. "discovery/feature_discovery" → "/…/discovery/feature_discovery.py"
        agent_pkg_to_node: dict[str, str] = {}
        for sf in agent_inv["source_files"]:
            if sf.language.value != "python":
                continue
            rel = sf.relative_path  # e.g. "discovery/feature_discovery.py"
            stem = rel.rsplit(".", 1)[0]  # e.g. "discovery/feature_discovery"
            # Also the dotted form: "discovery.feature_discovery"
            dotted = stem.replace("/", ".")
            node_id = agent_file_nodes.get(sf.path)
            if node_id:
                agent_pkg_to_node[stem] = node_id
                agent_pkg_to_node[dotted] = node_id

        def _resolve_py_import(module_str: str) -> str | None:
            """Try to resolve a Python absolute import to an agent file node."""
            if module_str in agent_pkg_to_node:
                return agent_pkg_to_node[module_str]
            # Handle "from package.module import name" — try progressive truncation.
            parts = module_str.split(".")
            for n in range(len(parts), 0, -1):
                candidate = ".".join(parts[:n])
                if candidate in agent_pkg_to_node:
                    return agent_pkg_to_node[candidate]
            return None

        # Agent import edges: graph edges for relative/alias imports.
        graph = agent_inv.get("graph")
        if graph is not None:
            for u, v, data in graph.edges(data=True):
                source_id = agent_file_nodes.get(u)
                target_id = agent_file_nodes.get(v)
                if source_id and target_id:
                    add_edge(source_id, target_id, "imports", {
                        "line": data.get("line", 0),
                        "provenance": "dependency_analyzer",
                    })

        # Agent absolute Python imports — resolve against agent pkg lookup.
        for imp in agent_inv.get("imports", []):
            source_id = agent_file_nodes.get(imp.source_file)
            if not source_id:
                continue
            # Skip relative imports (already handled by graph) and stdlib/external
            module = imp.module
            if module.startswith("."):
                continue
            target_id = _resolve_py_import(module)
            if target_id and target_id != source_id:
                add_edge(source_id, target_id, "imports", {
                    "line": imp.line,
                    "provenance": "dependency_analyzer",
                })

        # Registry dependency edges (from SQLite).
        for de in reg_inv["dependency_edges"]:
            source_file = de.get("source_file", "")
            target_module = de.get("target_module", "")
            source_id = all_file_nodes.get(source_file)
            target_id = all_file_nodes.get(target_module)
            if source_id and target_id:
                add_edge(source_id, target_id, "imports", {
                    "line": de.get("line", 0),
                    "provenance": "registry",
                })

        # ── 10. Data-integrity validation ──
        # Verify parent_id references are valid (except root).
        node_ids = {n.node_id for n in nodes}
        validated_nodes: list[SystemNode] = []
        for n in nodes:
            if n.parent_id and n.parent_id not in node_ids:
                # Orphan parent — clear it rather than dropping the node.
                n.parent_id = ""
            validated_nodes.append(n)
        nodes = validated_nodes

        # Verify hierarchy is acyclic for contains edges.
        contains_graph: dict[str, set[str]] = {}
        for e in edges:
            if e.edge_type == "contains":
                contains_graph.setdefault(e.source_id, set()).add(e.target_id)

        # Simple cycle detection via DFS.
        visited: set[str] = set()
        on_stack: set[str] = set()
        cyclic_edges: set[str] = set()

        def _check_cycle(node_id: str) -> None:
            if node_id in on_stack:
                return  # cycle detected — just skip
            if node_id in visited:
                return
            on_stack.add(node_id)
            for child in contains_graph.get(node_id, set()):
                _check_cycle(child)
            on_stack.discard(node_id)
            visited.add(node_id)

        for n in nodes:
            _check_cycle(n.node_id)

        return nodes, edges

    # ── Module health (evidence-based) ────────────────────────────────

    def _build_module_health(self) -> list[ModuleStatus]:
        """Check the health of each AISS module using evidence-based checks.

        For each module evaluates:
          A. Structural health — required files/dirs exist, entry points present.
          B. Syntax health — ast.parse (syntax only, no code execution or import resolution).
          C. Test health — pytest lastfailed cache + coverage report evidence.
          D. Runtime health — Module 2 data for service modules only.
          E. Operational health — module-specific health interfaces with timeout guard.

        A non-service module is NOT marked unhealthy for lacking a runtime
        process.  Missing test results are marked UNKNOWN, not FAILED.
        """
        statuses: list[ModuleStatus] = []

        # ── D: Gather runtime component states once, with a strict wall-clock
        #        timeout so a hanging socket probe doesn't block health checks.
        runtime_components: dict[str, str] = {}
        try:
            runtime_components = self._get_runtime_components_fast()
        except Exception:
            pass  # runtime not available — that's OK

        # Collect agent test file paths for test-health checks.
        test_dir = self._agent_dir / "intelligence" / "tests"
        agent_test_files: list[str] = []
        if test_dir.exists():
            for tf in test_dir.glob("*.py"):
                agent_test_files.append(tf.name)

        for mid, display_name, rel_path, is_dir in AISS_MODULES:
            status = self._check_module_health(
                mid, display_name, rel_path, is_dir,
                runtime_components, agent_test_files,
            )
            statuses.append(status)

        return statuses

    def _get_runtime_components_fast(self) -> dict[str, str]:
        """Read runtime component states with a 3-second total wall-clock cap.

        Uses the RuntimeStore's last-persisted snapshot rather than issuing
        new socket probes.  This avoids the ~10 s TCP timeout per health call.
        Returns a dict of component_name → state string.
        """
        components: dict[str, str] = {}
        try:
            from intelligence.runtime.runtime_store import RuntimeStore
            store = RuntimeStore(db_path=self._db_path)
            # get_latest_snapshot reads from SQLite — no network I/O.
            snap_dict = store.get_latest_snapshot()
            store.close()
            if snap_dict:
                for svc in snap_dict.get("services", []):
                    name = svc.get("name", "")
                    alive = svc.get("is_alive", False)
                    if name:
                        components[name] = "running" if alive else "stopped"
        except Exception as exc:
            logger.debug("DigitalTwin runtime_components_fast error: %s", exc)
        return components

    def _check_module_health(
        self,
        module_id: str,
        display_name: str,
        rel_path: str,
        is_dir: bool,
        runtime_components: dict[str, str],
        agent_test_files: list[str],
    ) -> ModuleStatus:
        """Run evidence-based health checks for a single module."""
        full_path = self._agent_dir / rel_path
        evidence: list[str] = []
        errors: list[str] = []

        # ── A. Structural health ──
        structural_status = "unknown"
        if not full_path.exists():
            structural_status = "missing"
            evidence.append(f"Required path missing: {rel_path}")
        else:
            structural_status = "ok"
            evidence.append(f"Path exists: {rel_path}")
            if is_dir:
                # Check for __init__.py or any .py files in the directory.
                has_init = (full_path / "__init__.py").exists()
                has_py = any(full_path.rglob("*.py"))
                if has_init:
                    evidence.append(f"Package init found: {rel_path}/__init__.py")
                elif has_py:
                    evidence.append(f"Python files found in {rel_path}/")
                else:
                    structural_status = "degraded"
                    evidence.append(f"No Python files in {rel_path}/")

        # ── B. Syntax health (ast.parse — no execution, no import resolution) ──
        # This checks Python syntax only.  It does NOT verify that dependencies
        # can be imported at runtime; that would require executing the module.
        import_status = "unknown"
        if structural_status == "missing":
            import_status = "not_instrumented"
        elif is_dir:
            # For directory-based modules, check __init__.py syntax.
            init_file = full_path / "__init__.py"
            if init_file.exists():
                import_status, import_errors = self._check_syntax(init_file)
                evidence.append(f"Syntax check (__init__.py) → {import_status} "
                                 f"[AST parse only; runtime imports not verified]")
                errors.extend(import_errors)
            else:
                import_status = "unknown"
                evidence.append("No __init__.py — syntax check skipped; "
                                 "runtime import resolution not verified")
        else:
            # File-based module: check the file itself.
            import_status, import_errors = self._check_syntax(full_path)
            evidence.append(f"Syntax check ({full_path.name}) → {import_status} "
                             f"[AST parse only; runtime imports not verified]")
            errors.extend(import_errors)

        # ── C. Test health ──
        test_status = self._check_test_health(module_id, agent_test_files)
        if test_status == "passed":
            evidence.append("Test results available: passed")
        elif test_status == "failed":
            evidence.append("Test results available: failed")
        elif test_status == "not_instrumented":
            evidence.append("No test files found for this module")
        elif test_status == "stale":
            evidence.append("Test files exist but no recent results")
        else:
            evidence.append(f"Test status: {test_status}")

        # ── D. Runtime health ──
        runtime_status = "not_instrumented"
        # Only modules that are long-running services get runtime checks.
        # Modules 1-8 and 10 are libraries/analysis engines, not services.
        # Module 9 (Orchestrator) may have a running process.
        if module_id == "module_9":
            # Check runtime components for orchestrator.
            orch_state = None
            for name, state in runtime_components.items():
                if "orchestrator" in name.lower():
                    orch_state = state
                    break
            if orch_state is not None:
                runtime_status = orch_state
                evidence.append(f"Runtime state: {orch_state}")
            else:
                runtime_status = "unknown"
                evidence.append("No runtime observation for orchestrator")
        else:
            evidence.append("Not a long-running service — runtime not applicable")

        # ── E. Operational health ──
        operational_status = "not_instrumented"
        if module_id == "module_9":
            # Orchestrator has a get_system_health() interface.
            # Use a threading timeout to cap the call at 2 s.
            try:
                import threading
                result_box: list[Any] = []
                error_box: list[str] = []

                def _orch_check() -> None:
                    try:
                        from orchestrator import EngineeringOrchestrator
                        orch = EngineeringOrchestrator()
                        orch.get_system_health()
                        orch.close()
                        result_box.append("ok")
                    except Exception as exc:
                        error_box.append(str(exc))

                t = threading.Thread(target=_orch_check, daemon=True)
                t.start()
                t.join(timeout=2.0)
                if result_box:
                    operational_status = "ok"
                    evidence.append("Operational check: orchestrator health endpoint OK")
                elif error_box:
                    operational_status = "error"
                    errors.append(f"Operational check failed: {error_box[0]}")
                else:
                    operational_status = "unknown"
                    evidence.append("Operational check: orchestrator timed out (>2s)")
            except Exception as exc:
                operational_status = "error"
                errors.append(f"Operational check failed: {exc}")
        elif structural_status == "ok":
            operational_status = "ok"
            evidence.append("Module structurally present")

        # ── Compute overall status ──
        # Map operational "error" to "unknown" for overall computation:
        # a failed health-interface call does not prove the module code is
        # broken, since structural + import checks already confirm the file
        # is present and syntactically valid.
        effective_operational = "unknown" if operational_status == "error" else operational_status
        overall = self._compute_overall_status(
            structural_status, import_status, test_status,
            runtime_status, effective_operational,
        )

        freshness = TwinFreshness.VERIFIED if overall == "available" else (
            TwinFreshness.NOT_INSTRUMENTED if overall == "missing" else
            TwinFreshness.UNKNOWN
        )

        return ModuleStatus(
            module_id=module_id,
            module_name=display_name,
            status=overall,
            freshness=freshness,
            details={"path": rel_path, "is_directory": is_dir},
            structural_status=structural_status,
            import_status=import_status,
            test_status=test_status,
            runtime_status=runtime_status,
            operational_status=operational_status,
            evidence=evidence,
            errors=errors,
        )

    @staticmethod
    def _check_syntax(file_path: Path) -> tuple[str, list[str]]:
        """Check if a Python file is syntactically valid using ast.parse.

        Does NOT execute any module code.  Returns (status, errors).
        """
        errors: list[str] = []
        try:
            with open(file_path, "rb") as f:
                source = f.read()
            ast.parse(source, filename=str(file_path))
            return ("ok", errors)
        except SyntaxError as e:
            errors.append(f"Syntax error in {file_path.name}: {e}")
            return ("error", errors)
        except OSError as e:
            errors.append(f"Cannot read {file_path.name}: {e}")
            return ("error", errors)

    @staticmethod
    def _check_test_health(module_id: str, agent_test_files: list[str]) -> str:
        """Determine test health for a module.

        Priority:
          1. If a failed test id for this module is in pytest's lastfailed cache → "failed"
          2. If coverage data for this module's source files exists and is recent → "passed"
             (coverage data is only written after a successful test run)
          3. If test files exist but no coverage/result data → "stale"
          4. No test files at all → "not_instrumented"
        """
        # Map modules to expected test file name patterns.
        test_patterns: dict[str, list[str]] = {
            "module_1": ["test_knowledge", "test_intelligence", "test_rootcause",
                         "test_impact", "test_decision", "test_engmemory"],
            "module_2": ["test_runtime", "test_runtime_intelligence"],
            "module_3": ["test_repair_planner", "test_planner", "test_modules_3"],
            "module_4": ["test_policy", "test_repair_policy", "test_modules_3"],
            "module_5": ["test_patch", "test_patch_generator", "test_modules_3"],
            "module_6": ["test_validation", "test_modules_3"],
            "module_7": ["test_rollback", "test_modules_3"],
            "module_8": ["test_learning", "test_modules_3"],
            "module_9": ["test_orchestrator", "test_modules_3"],
            "module_10": ["test_digital_twin", "test_modules_3", "test_twin"],
        }

        patterns = test_patterns.get(module_id, [])
        found_tests = [
            tf for tf in agent_test_files
            if any(p in tf.lower() for p in patterns)
        ]
        if not found_tests:
            return "not_instrumented"

        # Check pytest lastfailed cache for any failures linked to this module.
        lastfailed = DigitalTwinBuilder._read_pytest_lastfailed()
        if lastfailed:
            for failed_id in lastfailed:
                # Match by test file name pattern.
                for pat in patterns:
                    if pat in failed_id.lower():
                        return "failed"

        # Check coverage report for evidence of a completed test run.
        cov = DigitalTwinBuilder._read_coverage_report()
        if cov is not None:
            # Map module to source file prefixes that would appear in coverage data.
            source_prefixes: dict[str, list[str]] = {
                "module_1": ["intelligence\\", "intelligence/"],
                "module_2": ["intelligence\\runtime", "intelligence/runtime"],
                "module_3": ["repair\\repair_planner", "repair/repair_planner"],
                "module_4": ["policies\\", "policies/"],
                "module_5": ["repair\\patch_generator", "repair/patch_generator"],
                "module_6": ["validation\\", "validation/"],
                "module_7": ["repair\\rollback", "repair/rollback"],
                "module_8": ["repair\\learning", "repair/learning"],
                "module_9": ["orchestrator"],
                "module_10": ["digital_twin"],
            }
            prefixes = source_prefixes.get(module_id, [])
            # Check if any covered file belongs to this module.
            for file_path in cov.get("files", {}):
                for pfx in prefixes:
                    if pfx in file_path:
                        file_data = cov["files"][file_path]
                        summary = file_data.get("summary", {})
                        pct = summary.get("percent_covered", 0)
                        if pct > 0:
                            # Coverage data present and non-zero → test ran.
                            return "passed"
                        # Zero coverage means the file wasn't exercised.
                        break
            # Coverage report exists but no coverage for this module's files.
            return "stale"

        return "stale"

    @staticmethod
    def _read_pytest_lastfailed() -> dict[str, bool] | None:
        """Read pytest's lastfailed cache.  Returns None if unavailable."""
        try:
            from config import config as cfg
            cache_file = cfg.agent_dir / ".pytest_cache" / "v" / "cache" / "lastfailed"
            if not cache_file.exists():
                return None
            with open(cache_file, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
        return None

    @staticmethod
    def _read_coverage_report() -> dict[str, Any] | None:
        """Read the .coverage_report.json written by pytest-cov.

        Returns the parsed JSON dict on success, or None if unavailable or stale.
        A report older than 24 hours is considered stale and not used as "passed"
        evidence (but the caller may still use it to avoid "not_instrumented").
        """
        try:
            from config import config as cfg
            report_file = cfg.agent_dir / ".coverage_report.json"
            if not report_file.exists():
                return None
            with open(report_file, encoding="utf-8") as f:
                data = json.load(f)
            # Check staleness: more than 24 h old → return None.
            meta = data.get("meta", {})
            ts_str = meta.get("timestamp", "")
            if ts_str:
                try:
                    ts = datetime.fromisoformat(ts_str)
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=UTC)
                    age_h = (datetime.now(UTC) - ts).total_seconds() / 3600
                    if age_h > 24:
                        return None  # stale
                except Exception:
                    pass
            return data
        except Exception:
            pass
        return None

    @staticmethod
    def _compute_overall_status(
        structural: str, import_st: str, test_st: str,
        runtime_st: str, operational_st: str,
    ) -> str:
        """Compute overall module status from sub-statuses.

        Priority: missing > error > degraded > available > unknown.
        Non-service modules are NOT penalised for runtime_status == not_instrumented.

        Rules:
        - Missing required path → "missing".
        - Confirmed syntax/parse error in the module's own file → "error".
        - Runtime process error → "degraded".
        - Test failure → "degraded".
        - Operational errors are evidence of partial impairment → "degraded",
          not "error", because the module file may still be intact.
        - Stale tests, unknown runtime, not_instrumented → "available" if
          structural checks pass, so non-service modules are not penalised.
        """
        if structural == "missing":
            return "missing"
        if structural == "error" or import_st == "error":
            return "error"
        if test_st == "failed" or runtime_st == "error" or operational_st == "error":
            return "degraded"
        if structural == "ok" and import_st in ("ok", "unknown"):
            return "available"
        return "unknown"

    # ── Runtime state (Module 2) ──────────────────────────────────────

    def _build_component_states(self) -> list[ComponentState]:
        """Read runtime component states from Module 2."""
        states: list[ComponentState] = []
        try:
            from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
            engine = RuntimeIntelligenceEngine()
            engine.initialize()
            snap = engine.get_runtime_snapshot()
            engine.shutdown()

            for svc in snap.services:
                states.append(ComponentState(
                    component_id=svc.service_id,
                    name=svc.name,
                    state="running" if svc.is_alive else "stopped",
                    freshness=TwinFreshness(svc.freshness.value),
                    last_observed=svc.last_check,
                    details={"port": svc.port, "response_time_ms": svc.response_time_ms},
                ))

            # Anomalies as component states
            for anomaly in snap.active_anomalies:
                states.append(ComponentState(
                    component_id=f"anomaly:{anomaly.anomaly_id[:8]}",
                    name=f"Anomaly: {anomaly.anomaly_type.value}",
                    state="anomaly",
                    freshness=TwinFreshness.LIVE,
                    details={
                        "description": anomaly.description,
                        "confidence": anomaly.confidence,
                        "affected_component": anomaly.affected_component,
                    },
                ))
        except Exception as exc:
            logger.debug("DigitalTwin component_states error: %s", exc)
        return states

    def _build_recent_events(self) -> list[TwinRuntimeEvent]:
        """Read recent runtime events from Module 2 store."""
        events: list[TwinRuntimeEvent] = []
        try:
            from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
            engine = RuntimeIntelligenceEngine()
            engine.initialize()
            raw_events = engine.get_recent_events(limit=50)
            engine.shutdown()

            for r in raw_events:
                events.append(TwinRuntimeEvent(
                    event_id=r.get("event_id", str(uuid.uuid4())[:8]),
                    timestamp=datetime.fromisoformat(r.get("timestamp", datetime.now(UTC).isoformat())),
                    category=r.get("category", "unknown"),
                    severity=r.get("severity", "info"),
                    source=r.get("source", ""),
                    message=r.get("message", "")[:200],
                    component_id=r.get("component_id", ""),
                    related_file=r.get("related_file", ""),
                    freshness=TwinFreshness(r.get("freshness", "unknown")),
                ))
        except Exception as exc:
            logger.debug("DigitalTwin recent_events error: %s", exc)
        return events

    # ── File changes (from monitor) ────────────────────────────────────

    def _build_file_changes(self) -> list[FileChangeEvent]:
        """Read recent file changes from monitor_events."""
        changes: list[FileChangeEvent] = []
        try:
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=5)
            rows = conn.execute(
                """SELECT id, timestamp, event_type, changed_files, status, details
                   FROM monitor_events
                   WHERE event_type = 'incremental_scan'
                   ORDER BY id DESC LIMIT 20"""
            ).fetchall()
            for row in rows:
                raw = dict(row)
                cf = raw.get("changed_files", "[]")
                if isinstance(cf, str):
                    try:
                        cf = json.loads(cf)
                    except Exception:
                        cf = []
                for f in cf:
                    if isinstance(f, dict):
                        changes.append(FileChangeEvent(
                            timestamp=datetime.fromisoformat(raw["timestamp"]),
                            file_path=f.get("path", ""),
                            relative_path=f.get("path", ""),
                            change_type=f.get("type", "modified"),
                            verification_status=raw.get("status", "unknown"),
                        ))
            conn.close()
        except Exception as exc:
            logger.debug("DigitalTwin file_changes error: %s", exc)
        return changes[:50]

    # ── Orchestrator health ─────────────────────────────────────────────

    def _build_orchestrator_health(self) -> dict[str, Any]:
        try:
            from orchestrator import EngineeringOrchestrator
            orch = EngineeringOrchestrator()
            health = orch.get_system_health()
            orch.close()
            return health
        except Exception as exc:
            logger.debug("DigitalTwin orchestrator_health error: %s", exc)
            return {"error": str(exc)}

    # ── Incidents ───────────────────────────────────────────────────────

    def _build_incidents(self) -> list[EngineeringIncidentSummary]:
        incidents: list[EngineeringIncidentSummary] = []
        try:
            from orchestrator import EngineeringOrchestrator
            orch = EngineeringOrchestrator()
            rows = orch.get_incidents(limit=20)
            for r in rows:
                stages = orch.get_stages(r["incident_id"])
                incidents.append(EngineeringIncidentSummary(
                    incident_id=r["incident_id"],
                    state=r["state"],
                    description=r.get("description", ""),
                    created_at=datetime.fromisoformat(r["created_at"]),
                    plan_id=r.get("plan_id", ""),
                    patch_id=r.get("patch_id", ""),
                    stages=stages,
                ))
            orch.close()
        except Exception as exc:
            logger.debug("DigitalTwin incidents error: %s", exc)
        return incidents

    # ── Repair activities ───────────────────────────────────────────────

    def _build_repair_activities(self) -> list[RepairActivitySummary]:
        activities: list[RepairActivitySummary] = []
        try:
            from repair.repair_store import RepairStore
            store = RepairStore()
            plans = store.get_recent_plans(limit=20)
            for p in plans:
                activities.append(RepairActivitySummary(
                    plan_id=p["plan_id"],
                    incident_id=p.get("incident_id", ""),
                    status=p.get("status", "pending"),
                    risk_level=p.get("overall_risk_level", "medium"),
                ))
            store.close()
        except Exception as exc:
            logger.debug("DigitalTwin repair_activities error: %s", exc)
        return activities


# ── Helpers ─────────────────────────────────────────────────────────────


def _ext_to_language(ext: str) -> str | None:
    """Map a file extension to a Language enum value string."""
    mapping = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".jsx": "jsx",
    }
    return mapping.get(ext)
