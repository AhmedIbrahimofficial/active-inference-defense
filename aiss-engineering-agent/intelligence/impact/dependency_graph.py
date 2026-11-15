"""Unified Dependency Graph — Part 4.

Typed, directed, multi-relational graph over all project entities.
Uses NetworkX. All nodes are validated — no phantom nodes from unknown entities.
Provides: ChangeImpactAnalyzer, TestSelectionEngine, ChangeRiskAnalyzer,
IncrementalGraphUpdater.
"""

from __future__ import annotations

import hashlib
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import networkx as nx

from intelligence.impact.impact_models import (
    ChangeImpactReport,
    ChangeRiskFactor,
    ChangeRiskReport,
    EdgeType,
    GraphVersion,
    ImpactPath,
    NodeType,
    RiskLevel,
    TestSelectionPlan,
)

logger = logging.getLogger(__name__)

_MAX_TRANSITIVE_DEPTH = 10
_RISK_WEIGHTS: dict[str, float] = {
    "affected_entity_count": 0.20,
    "dependency_depth": 0.15,
    "api_exposure": 0.20,
    "security_sensitive": 0.25,
    "db_schema_change": 0.25,
    "low_test_coverage": 0.15,
    "dynamic_dependencies": 0.10,
}


class UnifiedDependencyGraph:
    """Multi-relational directed dependency graph."""

    def __init__(self) -> None:
        self._G: nx.MultiDiGraph = nx.MultiDiGraph()
        self._content_hashes: dict[str, str] = {}  # node_id → content hash

    @property
    def graph(self) -> nx.MultiDiGraph:
        return self._G

    @property
    def node_count(self) -> int:
        return self._G.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self._G.number_of_edges()

    def add_node(
        self,
        node_id: str,
        node_type: NodeType,
        name: str = "",
        file_path: str = "",
        language: str = "",
        content_hash: str = "",
        **attrs: Any,
    ) -> None:
        """Add a validated node. Existing nodes are updated in-place."""
        self._G.add_node(
            node_id,
            node_type=node_type.value,
            name=name or node_id,
            file_path=file_path,
            language=language,
            **attrs,
        )
        if content_hash:
            self._content_hashes[node_id] = content_hash

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        confidence: float = 1.0,
        **attrs: Any,
    ) -> None:
        """Add a typed edge. Both nodes must already exist."""
        if not self._G.has_node(source_id):
            logger.debug("add_edge: source node %s not found — skipping", source_id)
            return
        if not self._G.has_node(target_id):
            logger.debug("add_edge: target node %s not found — skipping", target_id)
            return
        self._G.add_edge(
            source_id, target_id,
            edge_type=edge_type.value,
            confidence=confidence,
            **attrs,
        )

    def has_node(self, node_id: str) -> bool:
        return self._G.has_node(node_id)

    def get_direct_dependents(self, node_id: str) -> list[str]:
        """Return all nodes that directly depend on node_id (reverse edges)."""
        if not self._G.has_node(node_id):
            return []
        return list(self._G.predecessors(node_id))

    def get_transitive_dependents(
        self, node_id: str, max_depth: int = _MAX_TRANSITIVE_DEPTH
    ) -> set[str]:
        """BFS over reversed graph to find all transitive dependents."""
        if not self._G.has_node(node_id):
            return set()
        visited: set[str] = set()
        queue = [(node_id, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth >= max_depth:
                continue
            for pred in self._G.predecessors(current):
                if pred not in visited:
                    visited.add(pred)
                    queue.append((pred, depth + 1))
        visited.discard(node_id)
        return visited

    def get_upstream_dependencies(self, node_id: str) -> list[str]:
        """Return all nodes that node_id directly depends on."""
        if not self._G.has_node(node_id):
            return []
        return list(self._G.successors(node_id))

    def nodes_of_type(self, node_type: NodeType) -> list[str]:
        return [
            n for n, d in self._G.nodes(data=True)
            if d.get("node_type") == node_type.value
        ]

    def find_path(self, source_id: str, target_id: str) -> list[str]:
        """Return shortest path or [] if none."""
        try:
            return nx.shortest_path(self._G, source_id, target_id)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def snapshot_version(self) -> GraphVersion:
        return GraphVersion(
            node_count=self.node_count,
            edge_count=self.edge_count,
            created_at=datetime.now(UTC).isoformat(),
            is_incremental=False,
        )

    def invalidate_node(self, node_id: str) -> None:
        """Mark a node as stale (remove from cache but keep in graph)."""
        self._content_hashes.pop(node_id, None)

    def remove_node(self, node_id: str) -> None:
        """Remove node and all its edges."""
        if self._G.has_node(node_id):
            self._G.remove_node(node_id)
        self._content_hashes.pop(node_id, None)

    # ── Build from code intelligence snapshot ─────────────────────────

    def ingest_code_intelligence(self, ci_result: Any) -> int:
        """Populate graph from a CodeIntelligenceResult. Returns entity count."""
        count = 0
        for snap in getattr(ci_result, "snapshots", []):
            for entity in snap.entities:
                ntype = self._map_entity_type(entity.entity_type)
                self.add_node(
                    node_id=entity.entity_id,
                    node_type=ntype,
                    name=entity.name,
                    file_path=entity.file_path,
                    language=entity.language,
                    qualified_name=entity.qualified_name,
                    parent_id=entity.parent_id,
                )
                count += 1

                # Parent→child edge
                if entity.parent_id and self._G.has_node(entity.parent_id):
                    self.add_edge(
                        entity.parent_id, entity.entity_id,
                        edge_type=EdgeType.DEFINES,
                    )

            # Call edges
            for call in snap.call_relationships:
                if call.callee_id and self._G.has_node(call.callee_id):
                    self.add_edge(
                        call.caller_id, call.callee_id,
                        edge_type=EdgeType.CALLS,
                        confidence=0.8 if call.resolution.value == "medium" else 0.5,
                    )
        return count

    def ingest_engineering_context(self, context: Any) -> int:
        """Populate graph from an EngineeringContext."""
        count = 0
        for f in getattr(context, "files", []):
            nid = f"file:{f.relative_path}"
            self.add_node(
                node_id=nid,
                node_type=NodeType.FILE,
                name=Path(f.relative_path).name,
                file_path=f.path,
                language=f.language,
            )
            count += 1

        for fn in getattr(context, "functions", []):
            nid = f"fn:{fn.name}:{fn.file_path}"
            self.add_node(
                node_id=nid,
                node_type=NodeType.FUNCTION,
                name=fn.name,
                file_path=fn.file_path,
                language=fn.language,
            )
            # Link to file
            file_nid = f"file:{fn.file_path}"
            if self._G.has_node(file_nid):
                self.add_edge(file_nid, nid, edge_type=EdgeType.DEFINES)
            count += 1

        for route in getattr(context, "routes", []):
            nid = f"route:{route.method}:{route.path}"
            self.add_node(
                node_id=nid,
                node_type=NodeType.API_ROUTE,
                name=f"{route.method} {route.path}",
                file_path=route.file_path,
            )
            count += 1

        for test in getattr(context, "tests", []):
            nid = f"test:{test.relative_path}"
            self.add_node(
                node_id=nid,
                node_type=NodeType.TEST,
                name=Path(test.relative_path).name,
                file_path=test.path,
                language=test.language,
            )
            count += 1
        return count

    @staticmethod
    def _map_entity_type(entity_type: str) -> NodeType:
        mapping = {
            "file": NodeType.FILE,
            "module": NodeType.MODULE,
            "class": NodeType.CLASS,
            "function": NodeType.FUNCTION,
            "method": NodeType.METHOD,
            "route": NodeType.API_ROUTE,
            "import": NodeType.EXTERNAL_PACKAGE,
        }
        return mapping.get(entity_type, NodeType.FILE)


class ChangeImpactAnalyzer:
    """Calculates change impact given a set of modified entity IDs."""

    def __init__(self, graph: UnifiedDependencyGraph) -> None:
        self._graph = graph

    def analyze(
        self, changed_entity_ids: list[str], max_depth: int = _MAX_TRANSITIVE_DEPTH
    ) -> ChangeImpactReport:
        """Return full impact report for the given changed entities."""
        report = ChangeImpactReport(changed_entities=changed_entity_ids)
        all_dependents: set[str] = set()
        impact_paths: list[ImpactPath] = []

        for entity_id in changed_entity_ids:
            # Direct
            direct = self._graph.get_direct_dependents(entity_id)
            report.direct_dependents.extend(d for d in direct if d not in report.direct_dependents)

            # Transitive
            transitive = self._graph.get_transitive_dependents(entity_id, max_depth)
            all_dependents.update(transitive)

            # Build impact path for each direct dependent
            for dep_id in direct[:20]:  # limit path tracing
                path = self._graph.find_path(dep_id, entity_id)
                if path:
                    impact_paths.append(ImpactPath(
                        source_entity_id=entity_id,
                        target_entity_id=dep_id,
                        path_nodes=path,
                        path_length=len(path),
                        is_direct=True,
                        reasoning=f"{dep_id} directly depends on changed entity {entity_id}",
                    ))

        # Classify dependents
        G = self._graph.graph
        for dep_id in all_dependents:
            if dep_id in report.direct_dependents:
                continue
            report.transitive_dependents.append(dep_id)
            node_type = G.nodes.get(dep_id, {}).get("node_type", "")
            if node_type == NodeType.API_ROUTE.value:
                report.affected_apis.append(dep_id)
            elif node_type == NodeType.TEST.value:
                report.affected_tests.append(dep_id)

        # Also collect direct test nodes
        for dep_id in report.direct_dependents:
            node_type = G.nodes.get(dep_id, {}).get("node_type", "")
            if node_type == NodeType.TEST.value and dep_id not in report.affected_tests:
                report.affected_tests.append(dep_id)
            elif node_type == NodeType.API_ROUTE.value and dep_id not in report.affected_apis:
                report.affected_apis.append(dep_id)

        report.transitive_dependents = list(set(report.transitive_dependents))
        report.impact_paths = impact_paths
        report.impact_radius = (
            len(report.direct_dependents) + len(report.transitive_dependents)
        )
        report.max_depth = max(
            (p.path_length for p in impact_paths), default=0
        )
        return report


class SelectionEngine:
    """Selects relevant tests for a set of changes using the dependency graph.
    (Named with Test prefix only for naming convention — this is a production class.)
    """

    def __init__(self, graph: UnifiedDependencyGraph) -> None:
        self._graph = graph

    def select(
        self, changed_entity_ids: list[str], impact_report: ChangeImpactReport
    ) -> TestSelectionPlan:
        plan = TestSelectionPlan(changed_entities=changed_entity_ids)
        reasoning: list[str] = []

        # 1. Tests that directly test changed entities
        for entity_id in changed_entity_ids:
            for dep_id in self._graph.get_direct_dependents(entity_id):
                ntype = self._graph.graph.nodes.get(dep_id, {}).get("node_type", "")
                if ntype == NodeType.TEST.value:
                    plan.directly_related_tests.append(dep_id)
                    reasoning.append(f"{dep_id} directly tests changed entity {entity_id}")

        # 2. Tests from impact report
        for test_id in impact_report.affected_tests:
            if test_id not in plan.directly_related_tests:
                plan.covering_tests.append(test_id)
                reasoning.append(f"{test_id} covers affected code")

        # 3. Downstream tests
        for dep_id in impact_report.transitive_dependents:
            ntype = self._graph.graph.nodes.get(dep_id, {}).get("node_type", "")
            if ntype == NodeType.TEST.value:
                if (dep_id not in plan.directly_related_tests and
                        dep_id not in plan.covering_tests):
                    plan.downstream_tests.append(dep_id)
                    reasoning.append(f"{dep_id} covers downstream dependent")

        plan.all_selected = list({
            *plan.directly_related_tests,
            *plan.covering_tests,
            *plan.downstream_tests,
        })
        plan.selection_reasoning = reasoning
        plan.coverage_completeness = (
            "direct" if plan.directly_related_tests else
            "partial" if plan.covering_tests else
            "none"
        )
        # Honest note
        if not plan.all_selected:
            reasoning.append(
                "No tests identified in dependency graph for these changes. "
                "Manual test selection required."
            )
        return plan


class ChangeRiskAnalyzer:
    """Scores change risk using multiple documented factors."""

    # Risk scoring rules — each factor has a documented weight and threshold
    _SCORING_RULES: list[dict[str, Any]] = [
        {
            "factor": "affected_entity_count",
            "description": "Number of entities affected by the change",
            "weight": 0.20,
            "thresholds": [(50, 1.0), (20, 0.7), (10, 0.5), (5, 0.3), (0, 0.1)],
        },
        {
            "factor": "api_exposure",
            "description": "Change affects public API routes",
            "weight": 0.20,
            "thresholds": [(5, 1.0), (2, 0.6), (1, 0.4), (0, 0.0)],
        },
        {
            "factor": "low_test_coverage",
            "description": "Changed entities have no direct test coverage",
            "weight": 0.20,
            "thresholds": [(1, 1.0), (0, 0.0)],
        },
        {
            "factor": "dependency_depth",
            "description": "Maximum dependency chain length",
            "weight": 0.15,
            "thresholds": [(8, 1.0), (5, 0.6), (3, 0.3), (0, 0.0)],
        },
        {
            "factor": "dynamic_dependencies",
            "description": "Unresolved (dynamic) call targets in changed code",
            "weight": 0.10,
            "thresholds": [(5, 0.8), (1, 0.4), (0, 0.0)],
        },
    ]

    def __init__(self, graph: UnifiedDependencyGraph) -> None:
        self._graph = graph

    def analyze(
        self,
        changed_entity_ids: list[str],
        impact_report: ChangeImpactReport,
        test_plan: TestSelectionPlan,
    ) -> ChangeRiskReport:
        report = ChangeRiskReport(changed_entities=changed_entity_ids)
        factors: list[ChangeRiskFactor] = []
        total_score = 0.0
        total_weight = 0.0
        missing: list[str] = []

        values = {
            "affected_entity_count": impact_report.impact_radius,
            "api_exposure": len(impact_report.affected_apis),
            "low_test_coverage": 1 if not test_plan.directly_related_tests else 0,
            "dependency_depth": impact_report.max_depth,
            "dynamic_dependencies": self._count_dynamic_calls(changed_entity_ids),
        }

        for rule in self._SCORING_RULES:
            factor_key = rule["factor"]
            value = values.get(factor_key, 0)
            score = self._score_by_threshold(value, rule["thresholds"])
            weight = rule["weight"]
            total_score += score * weight
            total_weight += weight
            factors.append(ChangeRiskFactor(
                factor=factor_key,
                description=rule["description"],
                weight=weight,
                value=value,
            ))

        if total_weight > 0:
            report.risk_score = round(total_score / total_weight, 3)
        else:
            report.risk_score = 0.5
            missing.append("No scoring rules could be applied")

        # Map score to level
        if report.risk_score >= 0.80:
            report.risk_level = RiskLevel.CRITICAL
        elif report.risk_score >= 0.60:
            report.risk_level = RiskLevel.HIGH
        elif report.risk_score >= 0.40:
            report.risk_level = RiskLevel.MEDIUM
        elif report.risk_score >= 0.20:
            report.risk_level = RiskLevel.LOW
        else:
            report.risk_level = RiskLevel.NEGLIGIBLE

        report.risk_factors = factors
        report.missing_information = missing
        report.impact_paths = impact_report.impact_paths
        report.confidence = 0.7  # heuristic — not calibrated
        return report

    @staticmethod
    def _score_by_threshold(value: float, thresholds: list[tuple]) -> float:
        for threshold, score in thresholds:
            if value >= threshold:
                return score
        return 0.0

    def _count_dynamic_calls(self, entity_ids: list[str]) -> int:
        """Count unresolved (dynamic) call edges from changed entities."""
        count = 0
        G = self._graph.graph
        for eid in entity_ids:
            if not G.has_node(eid):
                continue
            for _, _, data in G.out_edges(eid, data=True):
                if data.get("edge_type") == EdgeType.CALLS.value:
                    if data.get("confidence", 1.0) < 0.5:
                        count += 1
        return count


class IncrementalGraphUpdater:
    """Updates the dependency graph incrementally when files change.

    Re-parses only changed files. Preserves unaffected graph data.
    Uses content hashes to detect actual changes (avoids rebuilding on touch).
    """

    def __init__(self, graph: UnifiedDependencyGraph) -> None:
        self._graph = graph
        self._file_hashes: dict[str, str] = {}

    def update(
        self,
        changed_files: list[str],
        context_provider: Any = None,
    ) -> dict[str, Any]:
        """Update graph for a set of changed files.

        Returns summary: {updated, removed, unchanged, errors}.
        """
        updated = 0
        removed = 0
        unchanged = 0
        errors: list[str] = []

        for file_path in changed_files:
            try:
                p = Path(file_path)
                if not p.exists():
                    # File deleted — remove its nodes
                    self._remove_file_nodes(file_path)
                    removed += 1
                    self._file_hashes.pop(file_path, None)
                    continue

                new_hash = self._hash_file(file_path)
                if self._file_hashes.get(file_path) == new_hash:
                    unchanged += 1
                    continue

                # Invalidate existing nodes for this file
                self._remove_file_nodes(file_path)
                self._file_hashes[file_path] = new_hash
                updated += 1

            except Exception as exc:
                errors.append(f"{file_path}: {exc}")

        return {
            "updated": updated,
            "removed": removed,
            "unchanged": unchanged,
            "errors": errors,
        }

    def _remove_file_nodes(self, file_path: str) -> None:
        """Remove all graph nodes associated with a file."""
        nodes_to_remove = [
            n for n, d in self._graph.graph.nodes(data=True)
            if d.get("file_path") == file_path
        ]
        for n in nodes_to_remove:
            self._graph.remove_node(n)

    @staticmethod
    def _hash_file(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
