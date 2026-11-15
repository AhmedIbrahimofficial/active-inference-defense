"""NetworkX-backed knowledge graph.

STAGE 5 — BUG-5 fixes:
  - add_relation() now REJECTS unknown endpoints with UnknownEntityError.
    No more phantom nodes created by NetworkX.add_edge().
  - _type_index remains fully consistent with _graph.
  - prune_to_limit() uses entity-type priority so PROJECT/FILE/ROUTE/TEST
    nodes are preserved before low-priority nodes are removed.
  - Attribute collision handling: reserved keys (entity_type, name,
    file_path, language) are stored in a separate namespace.
"""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any

import networkx as nx

from intelligence.knowledge.knowledge_models import (
    EntityType,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeSnapshot,
    RelationType,
)

logger = logging.getLogger(__name__)

# ── Reserved attribute keys stored directly on the NetworkX node ──────────
_RESERVED_KEYS = frozenset({"entity_type", "name", "file_path", "language"})


class UnknownEntityError(ValueError):
    """Raised when add_relation() references a node that does not exist."""


class KnowledgeGraph:
    """Directed knowledge graph with typed entities and relationships.

    Thread-safety: NOT thread-safe. Each operation creates its own graph.
    """

    # Entity type priority for pruning (higher = protected).
    # Lower-priority nodes are removed first when the graph exceeds max_nodes.
    _DEFAULT_PRUNE_PRIORITY: dict[str, int] = {
        "project": 100,
        "module": 90,
        "file": 80,
        "route": 70,
        "test": 75,
        "function": 60,
        "class": 60,
        "dependency": 50,
        "incident": 40,
        "runtime_event": 30,
        "evidence": 20,
    }

    def __init__(
        self,
        prune_priority: dict[str, int] | None = None,
    ) -> None:
        self._graph: nx.DiGraph = nx.DiGraph()
        self._type_index: dict[EntityType, set[str]] = {t: set() for t in EntityType}
        self._prune_priority: dict[str, int] = prune_priority or dict(self._DEFAULT_PRUNE_PRIORITY)

    # ── Node operations ────────────────────────────────────────────────

    def add_entity(self, entity: KnowledgeEntity) -> None:
        """Add or update an entity node.

        Reserved keys (entity_type, name, file_path, language) are stored
        directly. Additional attributes go into an 'attrs' sub-dict to avoid
        collision with reserved keys.
        """
        key = entity.node_key()

        # Separate reserved from additional attributes
        safe_attrs: dict[str, Any] = {}
        collisions: list[str] = []
        for k, v in entity.attributes.items():
            if k in _RESERVED_KEYS:
                collisions.append(k)
                safe_attrs[f"_attr_{k}"] = v   # rename to avoid collision
            else:
                safe_attrs[k] = v

        if collisions:
            logger.debug(
                "Entity '%s' attribute collision on reserved keys %s — renamed with _attr_ prefix",
                key, collisions,
            )

        self._graph.add_node(
            key,
            entity_type=entity.entity_type.value,
            name=entity.name,
            file_path=entity.file_path,
            language=entity.language,
            **safe_attrs,
        )
        self._type_index[entity.entity_type].add(key)

    def get_entity(self, entity_id: str) -> KnowledgeEntity | None:
        if entity_id not in self._graph:
            return None
        data = self._graph.nodes[entity_id]
        # Reconstruct attributes (skip reserved keys; restore _attr_ prefixed ones)
        attrs: dict[str, Any] = {}
        for k, v in data.items():
            if k in _RESERVED_KEYS:
                continue
            if k.startswith("_attr_"):
                attrs[k[6:]] = v    # restore original key name
            else:
                attrs[k] = v
        return KnowledgeEntity(
            entity_id=entity_id,
            entity_type=EntityType(data.get("entity_type", EntityType.FILE.value)),
            name=str(data.get("name", entity_id)),
            file_path=str(data.get("file_path", "")),
            language=str(data.get("language", "")),
            attributes=attrs,
        )

    def has_entity(self, entity_id: str) -> bool:
        return entity_id in self._graph

    def entities_of_type(self, entity_type: EntityType) -> list[KnowledgeEntity]:
        result = []
        for eid in self._type_index.get(entity_type, set()):
            entity = self.get_entity(eid)
            if entity:
                result.append(entity)
        return result

    # ── Edge operations ────────────────────────────────────────────────

    def add_relation(self, relation: KnowledgeRelation) -> None:
        """Add a directed relationship.

        BUG-5 fix: RAISES UnknownEntityError if either endpoint does not exist.
        This prevents NetworkX from silently creating phantom nodes.
        """
        if not self.has_entity(relation.source_id):
            raise UnknownEntityError(
                f"add_relation: source entity '{relation.source_id}' not in graph. "
                "Register it with add_entity() first."
            )
        if not self.has_entity(relation.target_id):
            raise UnknownEntityError(
                f"add_relation: target entity '{relation.target_id}' not in graph. "
                "Register it with add_entity() first."
            )
        self._graph.add_edge(
            relation.source_id,
            relation.target_id,
            relation_type=relation.relation_type.value,
            weight=relation.weight,
            **relation.attributes,
        )

    def add_relation_if_exists(self, relation: KnowledgeRelation) -> bool:
        """Add relation only if both endpoints exist. Returns True if added.

        Use this for optional relations (e.g. test↔source heuristic links)
        where missing endpoints are expected and should be silently skipped.
        """
        if not self.has_entity(relation.source_id) or not self.has_entity(relation.target_id):
            return False
        self._graph.add_edge(
            relation.source_id,
            relation.target_id,
            relation_type=relation.relation_type.value,
            weight=relation.weight,
            **relation.attributes,
        )
        return True

    def get_relations(
        self,
        source_id: str,
        relation_type: RelationType | None = None,
    ) -> list[KnowledgeRelation]:
        result = []
        for _, target, data in self._graph.out_edges(source_id, data=True):
            rt = data.get("relation_type", "")
            if relation_type and rt != relation_type.value:
                continue
            result.append(KnowledgeRelation(
                source_id=source_id,
                target_id=target,
                relation_type=RelationType(rt) if rt else RelationType.DEPENDS_ON,
                weight=float(data.get("weight", 1.0)),
            ))
        return result

    def get_predecessors(
        self,
        entity_id: str,
        relation_type: RelationType | None = None,
    ) -> list[str]:
        preds = []
        for pred, _, data in self._graph.in_edges(entity_id, data=True):
            rt = data.get("relation_type", "")
            if relation_type and rt != relation_type.value:
                continue
            preds.append(pred)
        return preds

    # ── Statistics ─────────────────────────────────────────────────────

    @property
    def node_count(self) -> int:
        return self._graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self._graph.number_of_edges()

    def snapshot(self) -> KnowledgeSnapshot:
        type_counts: Counter[str] = Counter()
        for _, data in self._graph.nodes(data=True):
            et = data.get("entity_type", "unknown")
            type_counts[et] += 1

        rel_counts: Counter[str] = Counter()
        for _, _, data in self._graph.edges(data=True):
            rt = data.get("relation_type", "unknown")
            rel_counts[rt] += 1

        has_cycles = not nx.is_directed_acyclic_graph(self._graph)
        validation_errors = self._validate()

        return KnowledgeSnapshot(
            node_count=self.node_count,
            edge_count=self.edge_count,
            entity_type_counts=dict(type_counts),
            relation_type_counts=dict(rel_counts),
            has_cycles=has_cycles,
            validation_errors=validation_errors,
        )

    # ── Validation ─────────────────────────────────────────────────────

    def _validate(self) -> list[str]:
        errors: list[str] = []
        for node, data in self._graph.nodes(data=True):
            if "entity_type" not in data:
                errors.append(f"Node '{node}' missing entity_type attribute")
        self_loops = list(nx.selfloop_edges(self._graph))
        if self_loops:
            errors.append(f"{len(self_loops)} self-loop(s) detected")
        return errors

    # ── Pruning (priority-aware) ───────────────────────────────────────

    def prune_to_limit(self, max_nodes: int) -> int:
        """Remove nodes to stay within max_nodes, protecting high-priority types.

        BUG-5 fix: pruning now respects entity_type priority.
        High-priority types (PROJECT, FILE, ROUTE, TEST) are protected.
        Low-priority types (RUNTIME_EVENT, EVIDENCE) are removed first.

        Within the same priority tier, lowest-degree nodes are removed first.
        """
        if self.node_count <= max_nodes:
            return 0

        to_remove_count = self.node_count - max_nodes

        # Sort nodes: (priority ascending, degree ascending) → remove lowest priority first
        def _sort_key(node: str) -> tuple[int, int]:
            data = self._graph.nodes.get(node, {})
            et = data.get("entity_type", "unknown")
            priority = self._prune_priority.get(et, 0)
            degree = self._graph.degree(node)
            return (priority, degree)

        candidates = sorted(self._graph.nodes(), key=_sort_key)
        remove_list = candidates[:to_remove_count]
        self._graph.remove_nodes_from(remove_list)
        for eid in remove_list:
            for s in self._type_index.values():
                s.discard(eid)

        logger.debug("Knowledge graph pruned: removed %d nodes", len(remove_list))
        return len(remove_list)

    # ── Traversal ──────────────────────────────────────────────────────

    def neighbors(self, entity_id: str) -> list[str]:
        return list(self._graph.successors(entity_id))

    def ancestors(self, entity_id: str, max_depth: int = 3) -> list[str]:
        try:
            return list(nx.ancestors(self._graph, entity_id))[:max_depth * 10]
        except nx.NetworkXError:
            return []

    def subgraph_for(self, entity_ids: list[str]) -> "KnowledgeGraph":
        sg_nx = self._graph.subgraph(entity_ids).copy()
        sg = KnowledgeGraph(prune_priority=dict(self._prune_priority))
        sg._graph = sg_nx
        return sg
