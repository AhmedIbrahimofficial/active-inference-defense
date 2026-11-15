"""Tests for KnowledgeEngine, KnowledgeGraph, and graph consistency."""

from __future__ import annotations

import pytest

from intelligence.knowledge.knowledge_engine import KnowledgeEngine
from intelligence.knowledge.knowledge_graph import KnowledgeGraph
from intelligence.knowledge.knowledge_models import (
    EntityType,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeSnapshot,
    RelationType,
)


@pytest.fixture()
def engine(test_cfg):
    return KnowledgeEngine(cfg=test_cfg)


class TestKnowledgeGraph:
    def test_add_and_retrieve_entity(self):
        graph = KnowledgeGraph()
        entity = KnowledgeEntity(
            entity_id="file:src/app.py",
            entity_type=EntityType.FILE,
            name="app.py",
            file_path="/src/app.py",
        )
        graph.add_entity(entity)
        retrieved = graph.get_entity("file:src/app.py")
        assert retrieved is not None
        assert retrieved.name == "app.py"
        assert retrieved.entity_type == EntityType.FILE

    def test_has_entity(self):
        graph = KnowledgeGraph()
        graph.add_entity(
            KnowledgeEntity(entity_id="x", entity_type=EntityType.FILE, name="x")
        )
        assert graph.has_entity("x")
        assert not graph.has_entity("nonexistent")

    def test_add_relation(self):
        graph = KnowledgeGraph()
        for eid, etype in [("a", EntityType.FILE), ("b", EntityType.TEST)]:
            graph.add_entity(
                KnowledgeEntity(entity_id=eid, entity_type=etype, name=eid)
            )
        graph.add_relation(
            KnowledgeRelation(source_id="a", target_id="b",
                              relation_type=RelationType.TESTED_BY)
        )
        relations = graph.get_relations("a", RelationType.TESTED_BY)
        assert len(relations) == 1
        assert relations[0].target_id == "b"

    def test_entities_of_type(self):
        graph = KnowledgeGraph()
        for i in range(3):
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=f"fn:{i}", entity_type=EntityType.FUNCTION, name=f"fn_{i}"
                )
            )
        graph.add_entity(
            KnowledgeEntity(entity_id="file:x", entity_type=EntityType.FILE, name="x")
        )
        fns = graph.entities_of_type(EntityType.FUNCTION)
        assert len(fns) == 3
        files = graph.entities_of_type(EntityType.FILE)
        assert len(files) == 1

    def test_snapshot_counts(self):
        graph = KnowledgeGraph()
        for i in range(5):
            graph.add_entity(
                KnowledgeEntity(entity_id=f"f:{i}", entity_type=EntityType.FILE, name=f"f{i}")
            )
        graph.add_relation(
            KnowledgeRelation(source_id="f:0", target_id="f:1",
                              relation_type=RelationType.IMPORTS)
        )
        snap = graph.snapshot()
        assert snap.node_count == 5
        assert snap.edge_count == 1

    def test_validation_detects_missing_entity_type(self):
        graph = KnowledgeGraph()
        # Manually inject a node without entity_type to trigger validation
        graph._graph.add_node("bare_node")
        snap = graph.snapshot()
        assert any("entity_type" in e for e in snap.validation_errors)

    def test_prune_to_limit(self):
        graph = KnowledgeGraph()
        for i in range(10):
            graph.add_entity(
                KnowledgeEntity(entity_id=f"n:{i}", entity_type=EntityType.FILE, name=f"n{i}")
            )
        removed = graph.prune_to_limit(5)
        assert removed == 5
        assert graph.node_count == 5

    def test_get_predecessors(self):
        graph = KnowledgeGraph()
        for eid in ["a", "b"]:
            graph.add_entity(
                KnowledgeEntity(entity_id=eid, entity_type=EntityType.FILE, name=eid)
            )
        graph.add_relation(
            KnowledgeRelation(source_id="a", target_id="b",
                              relation_type=RelationType.IMPORTS)
        )
        preds = graph.get_predecessors("b")
        assert "a" in preds


class TestKnowledgeEngine:
    def test_ingest_minimal_context(self, engine, minimal_context):
        snap = engine.ingest(minimal_context)
        assert isinstance(snap, KnowledgeSnapshot)
        assert snap.node_count >= 2  # project + file

    def test_ingest_rich_context(self, engine, rich_context):
        snap = engine.ingest(rich_context)
        assert snap.node_count >= 10
        assert snap.edge_count >= 5
        assert "project" in snap.entity_type_counts

    def test_ingest_creates_project_node(self, engine, minimal_context):
        snap = engine.ingest(minimal_context)
        assert snap.entity_type_counts.get("project", 0) >= 1

    def test_ingest_creates_file_nodes(self, engine, rich_context):
        snap = engine.ingest(rich_context)
        assert snap.entity_type_counts.get("file", 0) == 3

    def test_ingest_creates_function_nodes(self, engine, rich_context):
        snap = engine.ingest(rich_context)
        assert snap.entity_type_counts.get("function", 0) == 5

    def test_ingest_creates_test_nodes(self, engine, rich_context):
        snap = engine.ingest(rich_context)
        assert snap.entity_type_counts.get("test", 0) == 2

    def test_ingest_creates_route_nodes(self, engine, rich_context):
        snap = engine.ingest(rich_context)
        assert snap.entity_type_counts.get("route", 0) == 2

    def test_prune_applied_at_limit(self, test_cfg, rich_context):
        cfg = test_cfg.model_copy(update={"max_graph_nodes": 5})
        eng = KnowledgeEngine(cfg=cfg)
        snap = eng.ingest(rich_context)
        assert snap.node_count <= 5

    def test_ingest_no_validation_errors_for_clean_context(self, engine, minimal_context):
        snap = engine.ingest(minimal_context)
        # Self-loop errors are expected; entity_type errors should not appear
        type_errors = [e for e in snap.validation_errors if "entity_type" in e]
        assert len(type_errors) == 0
