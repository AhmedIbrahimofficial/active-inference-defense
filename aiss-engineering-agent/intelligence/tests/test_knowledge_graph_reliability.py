"""STAGE 5 tests — BUG-5: Knowledge graph phantom node prevention.

Covers:
- add_relation() raises UnknownEntityError for unknown endpoints
- add_relation_if_exists() silently skips unknown endpoints
- Graph and type_index remain consistent after rejected relations
- Attribute key collision handling
- Priority-aware pruning
- Snapshot validation after operations
"""

from __future__ import annotations

import pytest

from intelligence.knowledge.knowledge_graph import KnowledgeGraph, UnknownEntityError
from intelligence.knowledge.knowledge_models import (
    EntityType,
    KnowledgeEntity,
    KnowledgeRelation,
    RelationType,
)


def _ent(eid: str, etype: EntityType = EntityType.FILE) -> KnowledgeEntity:
    return KnowledgeEntity(entity_id=eid, entity_type=etype, name=eid)


class TestPhantomNodePrevention:
    """BUG-5: add_relation must not create phantom nodes."""

    def test_add_relation_raises_for_unknown_source(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("b", EntityType.TEST))
        with pytest.raises(UnknownEntityError, match="source entity"):
            g.add_relation(KnowledgeRelation(
                source_id="nonexistent_a",
                target_id="b",
                relation_type=RelationType.TESTED_BY,
            ))

    def test_add_relation_raises_for_unknown_target(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a", EntityType.FILE))
        with pytest.raises(UnknownEntityError, match="target entity"):
            g.add_relation(KnowledgeRelation(
                source_id="a",
                target_id="nonexistent_b",
                relation_type=RelationType.TESTED_BY,
            ))

    def test_node_count_unchanged_after_rejected_relation(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a"))
        initial_count = g.node_count
        with pytest.raises(UnknownEntityError):
            g.add_relation(KnowledgeRelation(
                source_id="a", target_id="ghost",
                relation_type=RelationType.IMPORTS,
            ))
        assert g.node_count == initial_count

    def test_edge_count_unchanged_after_rejected_relation(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a"))
        with pytest.raises(UnknownEntityError):
            g.add_relation(KnowledgeRelation(
                source_id="a", target_id="ghost",
                relation_type=RelationType.IMPORTS,
            ))
        assert g.edge_count == 0

    def test_has_entity_false_for_rejected_phantom(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a"))
        try:
            g.add_relation(KnowledgeRelation(
                source_id="a", target_id="phantom",
                relation_type=RelationType.IMPORTS,
            ))
        except UnknownEntityError:
            pass
        assert not g.has_entity("phantom")

    def test_type_index_consistent_after_rejected_relation(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a", EntityType.FILE))
        try:
            g.add_relation(KnowledgeRelation(
                source_id="a", target_id="phantom",
                relation_type=RelationType.IMPORTS,
            ))
        except UnknownEntityError:
            pass
        # type_index must not contain phantom
        all_indexed = set()
        for s in g._type_index.values():
            all_indexed.update(s)
        assert "phantom" not in all_indexed

    def test_add_relation_if_exists_skips_silently(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a"))
        result = g.add_relation_if_exists(KnowledgeRelation(
            source_id="a", target_id="nonexistent",
            relation_type=RelationType.IMPORTS,
        ))
        assert result is False
        assert g.node_count == 1
        assert g.edge_count == 0

    def test_add_relation_if_exists_succeeds_when_both_exist(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a"))
        g.add_entity(_ent("b"))
        result = g.add_relation_if_exists(KnowledgeRelation(
            source_id="a", target_id="b",
            relation_type=RelationType.IMPORTS,
        ))
        assert result is True
        assert g.edge_count == 1

    def test_snapshot_no_entity_type_errors_after_clean_operations(self):
        g = KnowledgeGraph()
        g.add_entity(_ent("a", EntityType.FILE))
        g.add_entity(_ent("b", EntityType.TEST))
        g.add_relation_if_exists(KnowledgeRelation(
            source_id="a", target_id="b", relation_type=RelationType.TESTED_BY
        ))
        snap = g.snapshot()
        type_errors = [e for e in snap.validation_errors if "entity_type" in e]
        assert len(type_errors) == 0


class TestAttributeCollisionHandling:
    def test_reserved_key_renamed_with_prefix(self):
        """Attribute named 'name' should be stored as '_attr_name'."""
        g = KnowledgeGraph()
        entity = KnowledgeEntity(
            entity_id="e1",
            entity_type=EntityType.FILE,
            name="real_name",
            attributes={"name": "collision_value", "custom_field": 42},
        )
        g.add_entity(entity)
        retrieved = g.get_entity("e1")
        assert retrieved is not None
        # The real 'name' attribute should be preserved
        assert retrieved.name == "real_name"
        # The collision key should be restored via _attr_ prefix
        assert "name" in retrieved.attributes
        assert retrieved.attributes["name"] == "collision_value"
        assert retrieved.attributes.get("custom_field") == 42

    def test_non_reserved_attributes_preserved(self):
        g = KnowledgeGraph()
        entity = KnowledgeEntity(
            entity_id="e1",
            entity_type=EntityType.FILE,
            name="app.py",
            attributes={"line_count": 150, "sha256": "abc123"},
        )
        g.add_entity(entity)
        retrieved = g.get_entity("e1")
        assert retrieved.attributes["line_count"] == 150
        assert retrieved.attributes["sha256"] == "abc123"


class TestPriorityAwarePruning:
    """Priority-aware pruning protects high-value entity types."""

    def test_low_priority_removed_before_high_priority(self):
        g = KnowledgeGraph()
        g.add_entity(KnowledgeEntity(entity_id="proj", entity_type=EntityType.PROJECT, name="project"))
        for i in range(5):
            g.add_entity(KnowledgeEntity(entity_id=f"ev{i}", entity_type=EntityType.RUNTIME_EVENT, name=f"ev{i}"))

        assert g.node_count == 6
        removed = g.prune_to_limit(4)
        assert removed == 2
        assert g.has_entity("proj")

    def test_file_nodes_preserved_over_runtime_events(self):
        g = KnowledgeGraph()
        for i in range(3):
            g.add_entity(KnowledgeEntity(entity_id=f"file{i}", entity_type=EntityType.FILE, name=f"file{i}"))
        for i in range(3):
            g.add_entity(KnowledgeEntity(entity_id=f"ev{i}", entity_type=EntityType.RUNTIME_EVENT, name=f"ev{i}"))

        g.prune_to_limit(3)
        for i in range(3):
            assert g.has_entity(f"file{i}"), f"file{i} should not have been pruned"

    def test_prune_does_not_exceed_limit(self):
        g = KnowledgeGraph()
        for i in range(20):
            g.add_entity(KnowledgeEntity(entity_id=f"n{i}", entity_type=EntityType.RUNTIME_EVENT, name=f"n{i}"))
        g.prune_to_limit(10)
        assert g.node_count == 10

    def test_prune_updates_type_index(self):
        g = KnowledgeGraph()
        g.add_entity(KnowledgeEntity(entity_id="proj", entity_type=EntityType.PROJECT, name="project"))
        for i in range(5):
            g.add_entity(KnowledgeEntity(entity_id=f"ev{i}", entity_type=EntityType.RUNTIME_EVENT, name=f"ev{i}"))
        g.prune_to_limit(3)
        ev_in_index = g._type_index[EntityType.RUNTIME_EVENT]
        for eid in ev_in_index:
            assert g.has_entity(eid)

    def test_prune_returns_zero_when_under_limit(self):
        g = KnowledgeGraph()
        for i in range(3):
            g.add_entity(_ent(f"n{i}"))
        removed = g.prune_to_limit(10)
        assert removed == 0
