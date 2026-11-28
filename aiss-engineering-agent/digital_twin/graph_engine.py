"""NetworkX-based dependency graph for the Digital Twin (Module 1).

Provides:
  - Component identity registry with stable IDs
  - Directed multi-graph (source → target, typed edges)
  - Graph integrity validation (no orphan edges, cycle detection for CONTAINS)
  - Serialisation / deserialisation (JSON snapshot)
  - Dependency traversal helpers (successors, predecessors, children)
  - Relationship evidence tracking

Design rules:
  - Every relationship must have at least one Evidence record.
  - Inferred relationships are stored separately and never presented as verified.
  - Graph traversal is depth-limited to prevent resource exhaustion.
"""

from __future__ import annotations

import json
from typing import Any

try:
    import networkx as nx
except ImportError:  # pragma: no cover
    raise ImportError(
        "networkx is required for the Digital Twin graph engine. "
        "Install it with: pip install networkx"
    )

from digital_twin.models import (
    Component,
    Relationship,
    RelationType,
)

_MAX_TRAVERSAL_DEPTH = 50


class GraphIntegrityError(ValueError):
    """Raised when a graph operation would violate integrity constraints."""


class DigitalTwinGraph:
    """NetworkX-backed component graph for the AISS Digital Twin.

    Thread-safety: not inherently thread-safe; external locking is the
    caller's responsibility if used from multiple threads.
    """

    def __init__(self) -> None:
        # MultiDiGraph: multiple typed edges between the same node pair allowed.
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()

    # ── Node management ────────────────────────────────────────────────────────

    def add_component(self, component: Component) -> None:
        """Add or update a component node."""
        self.graph.add_node(
            component.id,
            component=component.model_dump(mode="json"),
        )

    def remove_component(self, component_id: str) -> None:
        """Remove a component and all its edges."""
        if component_id in self.graph:
            self.graph.remove_node(component_id)

    def get_component(self, component_id: str) -> dict[str, Any] | None:
        """Return the raw node data dict or None."""
        if component_id not in self.graph:
            return None
        data = self.graph.nodes[component_id]
        return data.get("component")

    def has_component(self, component_id: str) -> bool:
        return component_id in self.graph

    @property
    def component_count(self) -> int:
        return self.graph.number_of_nodes()

    # ── Edge management ──────────────────────────────────────────────────────���─

    def add_relationship(self, relationship: Relationship) -> None:
        """Add a directed typed edge, validating both endpoints exist."""
        if relationship.source_id not in self.graph:
            raise GraphIntegrityError(
                f"Relationship source not in graph: {relationship.source_id!r}"
            )
        if relationship.target_id not in self.graph:
            raise GraphIntegrityError(
                f"Relationship target not in graph: {relationship.target_id!r}"
            )
        self.graph.add_edge(
            relationship.source_id,
            relationship.target_id,
            id=relationship.id,
            type=relationship.type.value,
            confidence=relationship.confidence,
            is_verified=relationship.is_verified,
            is_inferred=relationship.is_inferred,
            evidence=[e.model_dump(mode="json") for e in relationship.evidence],
        )

    def remove_relationship(self, rel_id: str) -> None:
        """Remove all edges matching the given relationship ID."""
        to_remove: list[tuple[str, str, int]] = []
        for u, v, key, data in self.graph.edges(data=True, keys=True):
            if data.get("id") == rel_id:
                to_remove.append((u, v, key))
        for u, v, key in to_remove:
            self.graph.remove_edge(u, v, key=key)

    @property
    def relationship_count(self) -> int:
        return self.graph.number_of_edges()

    # ── Traversal ──────────────────────────────────────────────────────────────

    def get_dependencies(self, component_id: str, depth: int = 1) -> list[str]:
        """Return direct successors (components this one depends on).

        ``depth`` > 1 for transitive dependencies (depth-limited BFS).
        """
        if component_id not in self.graph:
            return []
        if depth <= 1:
            return list(self.graph.successors(component_id))
        # BFS
        visited: set[str] = set()
        queue = [component_id]
        level = 0
        while queue and level < min(depth, _MAX_TRAVERSAL_DEPTH):
            next_queue: list[str] = []
            for node in queue:
                for suc in self.graph.successors(node):
                    if suc != component_id and suc not in visited:
                        visited.add(suc)
                        next_queue.append(suc)
            queue = next_queue
            level += 1
        return list(visited)

    def get_dependents(self, component_id: str, depth: int = 1) -> list[str]:
        """Return direct predecessors (components that depend on this one)."""
        if component_id not in self.graph:
            return []
        if depth <= 1:
            return list(self.graph.predecessors(component_id))
        visited: set[str] = set()
        queue = [component_id]
        level = 0
        while queue and level < min(depth, _MAX_TRAVERSAL_DEPTH):
            next_queue: list[str] = []
            for node in queue:
                for pre in self.graph.predecessors(node):
                    if pre != component_id and pre not in visited:
                        visited.add(pre)
                        next_queue.append(pre)
            queue = next_queue
            level += 1
        return list(visited)

    def get_children(self, component_id: str) -> list[str]:
        """Return direct CONTAINS children."""
        children: list[str] = []
        for _, target, data in self.graph.edges(component_id, data=True):
            if data.get("type") == RelationType.CONTAINS.value:
                children.append(target)
        return children

    def get_edges(
        self,
        source_id: str | None = None,
        target_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return edges optionally filtered by source/target."""
        result = []
        if source_id:
            edges = self.graph.edges(source_id, data=True)
        elif target_id:
            edges = self.graph.in_edges(target_id, data=True)
        else:
            edges = self.graph.edges(data=True)
        for u, v, data in edges:
            if target_id and v != target_id:
                continue
            result.append({"source_id": u, "target_id": v, **data})
        return result

    # ── Analysis ───────────────────────────────────────────────────────────────

    def get_edges_for_components(self, component_ids: set[str]) -> list[dict[str, Any]]:
        """Return every current edge incident to at least one supplied component."""
        if not component_ids:
            return []
        seen: set[tuple[str, str, int]] = set()
        result: list[dict[str, Any]] = []
        edge_views = (
            self.graph.out_edges(component_ids, data=True, keys=True),
            self.graph.in_edges(component_ids, data=True, keys=True),
        )
        for view in edge_views:
            for source, target, key, data in view:
                identity = (source, target, key)
                if identity in seen:
                    continue
                seen.add(identity)
                result.append({"source_id": source, "target_id": target, **data})
        return result

    def find_cycles(self) -> list[list[str]]:
        """Find cycles in the CONTAINS sub-graph (should be a DAG)."""
        contains_graph = nx.DiGraph()
        for u, v, data in self.graph.edges(data=True):
            if data.get("type") == RelationType.CONTAINS.value:
                contains_graph.add_edge(u, v)
        try:
            cycles = list(nx.simple_cycles(contains_graph))
        except nx.NetworkXError:
            cycles = []
        return cycles

    def find_orphans(self) -> list[str]:
        """Return nodes with no parent (no incoming CONTAINS edge)."""
        has_parent: set[str] = set()
        for _, v, data in self.graph.edges(data=True):
            if data.get("type") == RelationType.CONTAINS.value:
                has_parent.add(v)
        return [n for n in self.graph.nodes if n not in has_parent]

    def validate_integrity(self) -> list[str]:
        """Run integrity checks.  Return list of error strings."""
        errors: list[str] = []
        # All edge endpoints must exist (guaranteed by add_relationship but check anyway)
        for u, v in self.graph.edges():
            if u not in self.graph:
                errors.append(f"Edge source not in graph: {u}")
            if v not in self.graph:
                errors.append(f"Edge target not in graph: {v}")
        cycles = self.find_cycles()
        for cycle in cycles:
            errors.append(f"Cycle in CONTAINS graph: {' → '.join(cycle)}")
        return errors

    # ── Serialisation ──────────────────────────────────────────────────────────

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serialisable snapshot of the graph."""
        return {
            "nodes": [
                {"id": node, **data}
                for node, data in self.graph.nodes(data=True)
            ],
            "edges": [
                {"source": source, "target": target, **data}
                for source, target, data in self.graph.edges(data=True)
            ],
            "meta": {
                "nodes": self.component_count,
                "edges": self.relationship_count,
            },
        }

    def to_json(self) -> str:
        return json.dumps(self.snapshot(), default=str)

    @classmethod
    def from_snapshot(cls, data: dict[str, Any]) -> "DigitalTwinGraph":
        """Restore a graph from a snapshot dict."""
        g = cls()
        for node in data.get("nodes", []):
            node_id = node.get("id")
            if node_id:
                g.graph.add_node(node_id, **{k: v for k, v in node.items() if k != "id"})
        for edge in data.get("edges", []):
            source = edge.get("source")
            target = edge.get("target")
            if source and target and source in g.graph and target in g.graph:
                g.graph.add_edge(source, target, **{k: v for k, v in edge.items() if k not in ("source", "target")})
        return g
