"""Analyse project-level and file-level dependencies.

Parses package.json / pyproject.toml manifests for declared dependencies and
builds an import-level dependency graph using NetworkX, where nodes are
source files and edges represent import relationships.
"""

from __future__ import annotations

import json
from pathlib import Path

import networkx as nx

from config import config
from registry.models import (
    DependencyEdge,
    DependencyNode,
    DependencyType,
    ImportDef,
    SourceFile,
)


class DependencyAnalyzer:
    """Builds a dependency graph from manifests and imports."""

    def __init__(self) -> None:
        self.cfg = config

    # ── Manifest parsing ────────────────────────────────────────────────

    def parse_package_json(self, path: Path) -> list[DependencyNode]:
        """Parse a package.json file and return declared dependencies."""
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return []

        deps: list[DependencyNode] = []
        path_str = str(path)

        for key, dep_type in [
            ("dependencies", DependencyType.DEPENDENCY),
            ("devDependencies", DependencyType.DEV_DEPENDENCY),
            ("peerDependencies", DependencyType.PEER_DEPENDENCY),
        ]:
            section = data.get(key)
            if isinstance(section, dict):
                for name, version in section.items():
                    deps.append(
                        DependencyNode(
                            name=name,
                            version=str(version),
                            dep_type=dep_type,
                            manifest_file=path_str,
                        )
                    )

        return deps

    def parse_pyproject_toml(self, path: Path) -> list[DependencyNode]:
        """Parse a pyproject.toml file and return declared dependencies."""
        try:
            with open(path, encoding="utf-8") as f:
                content = f.read()
        except OSError:
            return []

        # Use tomllib (Python 3.11+) for parsing
        import tomllib

        try:
            data = tomllib.loads(content)
        except Exception:
            return []

        deps: list[DependencyNode] = []
        path_str = str(path)

        # [project] dependencies
        project = data.get("project", {})
        if isinstance(project, dict):
            for dep_str in project.get("dependencies", []):
                name = dep_str.split(">")[0].split("<")[0].split("=")[0].split("!")[0].split("[")[0].strip()
                deps.append(
                    DependencyNode(
                        name=name,
                        version=dep_str,
                        dep_type=DependencyType.DEPENDENCY,
                        manifest_file=path_str,
                    )
                )

            # Optional dependencies
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                for _group_name, group_deps in optional.items():
                    for dep_str in group_deps:
                        name = dep_str.split(">")[0].split("<")[0].split("=")[0].split("!")[0].split("[")[0].strip()
                        deps.append(
                            DependencyNode(
                                name=name,
                                version=dep_str,
                                dep_type=DependencyType.DEPENDENCY,
                                manifest_file=path_str,
                            )
                        )

        # [tool.poetry.dependencies]
        poetry = data.get("tool", {}).get("poetry", {})
        if isinstance(poetry, dict):
            for name, version in poetry.get("dependencies", {}).items():
                if name == "python":
                    continue
                deps.append(
                    DependencyNode(
                        name=name,
                        version=str(version),
                        dep_type=DependencyType.DEPENDENCY,
                        manifest_file=path_str,
                    )
                )
            for name, version in poetry.get("dev-dependencies", {}).items():
                deps.append(
                    DependencyNode(
                        name=name,
                        version=str(version),
                        dep_type=DependencyType.DEV_DEPENDENCY,
                        manifest_file=path_str,
                    )
                )

        return deps

    def parse_requirements_txt(self, path: Path) -> list[DependencyNode]:
        """Parse a requirements.txt file."""
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return []

        deps: list[DependencyNode] = []
        path_str = str(path)

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            name = line.split(">")[0].split("<")[0].split("=")[0].split("!")[0].split("[")[0].strip()
            if name:
                deps.append(
                    DependencyNode(
                        name=name,
                        version=line,
                        dep_type=DependencyType.DEPENDENCY,
                        manifest_file=path_str,
                    )
                )

        return deps

    def parse_manifests(self, manifest_paths: list[Path]) -> list[DependencyNode]:
        """Parse all manifest files and return aggregated dependencies."""
        all_deps: list[DependencyNode] = []
        for mp in manifest_paths:
            if mp.name == "package.json":
                all_deps.extend(self.parse_package_json(mp))
            elif mp.name == "pyproject.toml":
                all_deps.extend(self.parse_pyproject_toml(mp))
            elif mp.name == "requirements.txt":
                all_deps.extend(self.parse_requirements_txt(mp))
        return all_deps

    # ── Import graph ────────────────────────────────────────────────────

    def build_import_graph(
        self,
        source_files: list[SourceFile],
        imports: list[ImportDef],
    ) -> tuple[nx.DiGraph, list[DependencyEdge]]:
        """Build a directed graph of file-level import dependencies.

        Nodes are source file paths. Edges point from the importing file to
        the resolved target file or module.

        Args:
            source_files: All source files in the project.
            imports: All import definitions discovered.

        Returns:
            A tuple of (NetworkX DiGraph, list of DependencyEdge objects).
        """
        graph = nx.DiGraph()

        # Add all source files as nodes
        for sf in source_files:
            graph.add_node(sf.path, language=sf.language.value, lines=sf.line_count)

        # Build a lookup for relative path resolution
        relative_to_abs: dict[str, str] = {}
        for sf in source_files:
            relative_to_abs[sf.relative_path] = sf.path
            # Also map without extension for TS/JS resolution
            stem = sf.relative_path.rsplit(".", 1)[0]
            relative_to_abs[stem] = sf.path

        edges: list[DependencyEdge] = []

        for imp in imports:
            source_file = imp.source_file
            target_module = imp.module

            # Resolve relative imports (./, ../)
            if target_module.startswith("."):
                resolved = self._resolve_relative(source_file, target_module, relative_to_abs)
                if resolved:
                    graph.add_edge(source_file, resolved, line=imp.line)
                    edges.append(
                        DependencyEdge(
                            source_file=source_file,
                            target_module=resolved,
                            line=imp.line,
                        )
                    )
            else:
                # External or aliased import — add as edge to module name
                # Check for @ alias (common in this project)
                if target_module.startswith("@/"):
                    resolved = self._resolve_alias(target_module, relative_to_abs)
                    if resolved:
                        graph.add_edge(source_file, resolved, line=imp.line)
                        edges.append(
                            DependencyEdge(
                                source_file=source_file,
                                target_module=resolved,
                                line=imp.line,
                            )
                        )
                else:
                    # External dependency — add as edge to module name node
                    if not graph.has_node(target_module):
                        graph.add_node(target_module, language="external", lines=0)
                    graph.add_edge(source_file, target_module, line=imp.line)
                    edges.append(
                        DependencyEdge(
                            source_file=source_file,
                            target_module=target_module,
                            line=imp.line,
                        )
                    )

        return graph, edges

    def _resolve_relative(
        self, source_file: str, target_module: str, relative_to_abs: dict[str, str]
    ) -> str | None:
        """Resolve a relative import path to an absolute file path."""
        source_path = Path(source_file).parent
        target_path = (source_path / target_module).resolve()

        # Try exact match
        target_str = str(target_path).replace("\\", "/")
        if target_str in relative_to_abs:
            return relative_to_abs[target_str]

        # Try with extensions
        for ext in [".ts", ".tsx", ".js", ".jsx", ".py"]:
            candidate = target_str + ext
            if candidate in relative_to_abs:
                return relative_to_abs[candidate]

        # Try relative_path format
        try:
            rel = str(target_path.relative_to(self.cfg.project_root)).replace("\\", "/")
            if rel in relative_to_abs:
                return relative_to_abs[rel]
            for ext in [".ts", ".tsx", ".js", ".jsx", ".py"]:
                candidate = rel + ext
                if candidate in relative_to_abs:
                    return relative_to_abs[candidate]
        except ValueError:
            pass

        return None

    def _resolve_alias(self, target_module: str, relative_to_abs: dict[str, str]) -> str | None:
        """Resolve @/ aliased imports to actual file paths."""
        # @/ maps to src/ in this project
        mapped = target_module.replace("@/", "src/")
        if mapped in relative_to_abs:
            return relative_to_abs[mapped]
        for ext in [".ts", ".tsx", ".js", ".jsx"]:
            candidate = mapped + ext
            if candidate in relative_to_abs:
                return relative_to_abs[candidate]
        # Try with /index
        index_candidate = mapped + "/index"
        if index_candidate in relative_to_abs:
            return relative_to_abs[index_candidate]
        for ext in [".ts", ".tsx", ".js", ".jsx"]:
            candidate = index_candidate + ext
            if candidate in relative_to_abs:
                return relative_to_abs[candidate]
        return None

    def get_graph_stats(self, graph: nx.DiGraph) -> dict[str, int]:
        """Return summary statistics for the dependency graph."""
        return {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "strongly_connected": nx.number_strongly_connected_components(graph),
            "density": round(nx.density(graph), 4) if graph.number_of_nodes() > 1 else 0,
        }
