"""Knowledge engine — ingests EngineeringContext into the knowledge graph.

Translates structured context into typed KnowledgeEntities and
KnowledgeRelations.  Reuses Phase A DependencyAnalyzer's import graph
where available instead of rebuilding it.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.context.context_models import EngineeringContext
from intelligence.knowledge.knowledge_graph import KnowledgeGraph
from intelligence.knowledge.knowledge_models import (
    EntityType,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeSnapshot,
    RelationType,
)

logger = logging.getLogger(__name__)


class KnowledgeEngine:
    """Ingests context and produces a populated KnowledgeGraph."""

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config

    def ingest(self, context: EngineeringContext) -> KnowledgeSnapshot:
        """Build a KnowledgeGraph from context and return a snapshot.

        The graph is rebuilt per-operation (lightweight for P1.0).
        Large graphs are pruned to cfg.max_graph_nodes.
        """
        graph = KnowledgeGraph()
        self._ingest_project(graph, context)
        self._ingest_files(graph, context)
        self._ingest_functions(graph, context)
        self._ingest_classes(graph, context)
        self._ingest_routes(graph, context)
        self._ingest_tests(graph, context)
        self._ingest_dependencies(graph, context)
        self._ingest_runtime_events(graph, context)
        self._ingest_incidents(graph, context)
        self._build_test_relations(graph, context)
        self._build_file_dependency_relations(graph, context)

        if graph.node_count > self.cfg.max_graph_nodes:
            removed = graph.prune_to_limit(self.cfg.max_graph_nodes)
            logger.info("Knowledge graph pruned: removed %d nodes", removed)

        snapshot = graph.snapshot()
        logger.debug(
            "Knowledge graph built: %d nodes, %d edges",
            snapshot.node_count,
            snapshot.edge_count,
        )
        return snapshot

    # ── Entity ingestion ───────────────────────────────────────────────

    def _project_id(self, context: EngineeringContext) -> str:
        return f"project:{context.project.project_name}"

    def _file_id(self, path: str) -> str:
        return f"file:{path}"

    def _function_id(self, name: str, file_path: str) -> str:
        return f"fn:{file_path}::{name}"

    def _class_id(self, name: str, file_path: str) -> str:
        return f"cls:{file_path}::{name}"

    def _route_id(self, path: str, method: str) -> str:
        return f"route:{method.upper()}:{path}"

    def _test_id(self, path: str) -> str:
        return f"test:{path}"

    def _dep_id(self, name: str) -> str:
        return f"dep:{name}"

    def _event_id(self, event_type: str, idx: int) -> str:
        return f"event:{event_type}:{idx}"

    def _incident_id(self, incident_id: str) -> str:
        return f"incident:{incident_id}"

    def _ingest_project(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        graph.add_entity(
            KnowledgeEntity(
                entity_id=self._project_id(context),
                entity_type=EntityType.PROJECT,
                name=context.project.project_name,
                attributes={
                    "total_files": context.project.total_source_files,
                    "total_functions": context.project.total_functions,
                    "total_routes": context.project.total_routes,
                    "languages": context.project.languages,
                },
            )
        )

    def _ingest_files(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        proj_id = self._project_id(context)
        for fc in context.files:
            fid = self._file_id(fc.path)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=fid,
                    entity_type=EntityType.FILE,
                    name=fc.relative_path or fc.path,
                    file_path=fc.path,
                    language=fc.language,
                    attributes={"line_count": fc.line_count, "sha256": fc.sha256},
                )
            )
            graph.add_relation_if_exists(
                KnowledgeRelation(
                    source_id=proj_id,
                    target_id=fid,
                    relation_type=RelationType.CONTAINS,
                )
            )

    def _ingest_functions(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        for fn in context.functions:
            fid = self._file_id(fn.file_path)
            fnid = self._function_id(fn.name, fn.file_path)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=fnid,
                    entity_type=EntityType.FUNCTION,
                    name=fn.name,
                    file_path=fn.file_path,
                    language=fn.language,
                    attributes={
                        "feature_type": fn.feature_type,
                        "is_exported": fn.is_exported,
                        "is_async": fn.is_async,
                        "parameters": fn.parameters,
                    },
                )
            )
            if graph.has_entity(fid):
                graph.add_relation_if_exists(
                    KnowledgeRelation(
                        source_id=fid,
                        target_id=fnid,
                        relation_type=RelationType.CONTAINS,
                    )
                )

    def _ingest_classes(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        for cls in context.classes:
            fid = self._file_id(cls.file_path)
            clsid = self._class_id(cls.name, cls.file_path)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=clsid,
                    entity_type=EntityType.CLASS,
                    name=cls.name,
                    file_path=cls.file_path,
                    language=cls.language,
                    attributes={
                        "methods": cls.methods,
                        "super_class": cls.super_class,
                    },
                )
            )
            if graph.has_entity(fid):
                graph.add_relation_if_exists(
                    KnowledgeRelation(
                        source_id=fid,
                        target_id=clsid,
                        relation_type=RelationType.CONTAINS,
                    )
                )
            if cls.super_class:
                parent_candidates = [
                    e for e in graph.entities_of_type(EntityType.CLASS)
                    if e.name == cls.super_class
                ]
                for parent in parent_candidates:
                    graph.add_relation_if_exists(
                        KnowledgeRelation(
                            source_id=clsid,
                            target_id=parent.entity_id,
                            relation_type=RelationType.INHERITS_FROM,
                        )
                    )

    def _ingest_routes(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        for r in context.routes:
            rid = self._route_id(r.path, r.method)
            fid = self._file_id(r.file_path)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=rid,
                    entity_type=EntityType.ROUTE,
                    name=f"{r.method} {r.path}",
                    file_path=r.file_path,
                    attributes={"framework": r.framework, "handler": r.handler_name},
                )
            )
            if r.file_path and graph.has_entity(fid):
                graph.add_relation_if_exists(
                    KnowledgeRelation(
                        source_id=fid,
                        target_id=rid,
                        relation_type=RelationType.CONTAINS,
                    )
                )

    def _ingest_tests(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        for t in context.tests:
            tid = self._test_id(t.path)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=tid,
                    entity_type=EntityType.TEST,
                    name=t.relative_path or t.path,
                    file_path=t.path,
                    language=t.language,
                    attributes={
                        "framework": t.framework,
                        "test_count": len(t.test_names),
                    },
                )
            )

    def _ingest_dependencies(self, graph: KnowledgeGraph, context: EngineeringContext) -> None:
        proj_id = self._project_id(context)
        for dep in context.dependencies:
            did = self._dep_id(dep.name)
            if not graph.has_entity(did):
                graph.add_entity(
                    KnowledgeEntity(
                        entity_id=did,
                        entity_type=EntityType.DEPENDENCY,
                        name=dep.name,
                        attributes={"version": dep.version, "dep_type": dep.dep_type},
                    )
                )
            graph.add_relation_if_exists(
                KnowledgeRelation(
                    source_id=proj_id,
                    target_id=did,
                    relation_type=RelationType.DEPENDS_ON,
                )
            )

    def _ingest_runtime_events(
        self, graph: KnowledgeGraph, context: EngineeringContext
    ) -> None:
        for i, ev in enumerate(context.runtime_events):
            eid = self._event_id(ev.event_type, i)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=eid,
                    entity_type=EntityType.RUNTIME_EVENT,
                    name=ev.event_type,
                    file_path=ev.file_path,
                    attributes={
                        "message": ev.message,
                        "severity": ev.severity,
                        "timestamp": ev.timestamp,
                    },
                )
            )
            if ev.file_path:
                fid = self._file_id(ev.file_path)
                if graph.has_entity(fid):
                    graph.add_relation_if_exists(
                        KnowledgeRelation(
                            source_id=eid,
                            target_id=fid,
                            relation_type=RelationType.OCCURRED_IN,
                        )
                    )

    def _ingest_incidents(
        self, graph: KnowledgeGraph, context: EngineeringContext
    ) -> None:
        for inc in context.incidents:
            iid = self._incident_id(inc.incident_id)
            graph.add_entity(
                KnowledgeEntity(
                    entity_id=iid,
                    entity_type=EntityType.INCIDENT,
                    name=inc.description[:60],
                    attributes={
                        "description": inc.description,
                        "affected_files": inc.affected_files,
                        "resolution": inc.resolution,
                    },
                )
            )
            for fp in inc.affected_files:
                fid = self._file_id(fp)
                if graph.has_entity(fid):
                    graph.add_relation_if_exists(
                        KnowledgeRelation(
                            source_id=iid,
                            target_id=fid,
                            relation_type=RelationType.AFFECTED_BY,
                        )
                    )

    # ── Derived relationships ──────────────────────────────────────────

    def _build_test_relations(
        self, graph: KnowledgeGraph, context: EngineeringContext
    ) -> None:
        """Link test files to the source files they likely test.

        Uses naming heuristics: test_foo.py → foo.py, foo.test.ts → foo.ts
        """
        file_by_stem: dict[str, str] = {}  # stem → entity_id
        for fc in context.files:
            from pathlib import Path
            stem = Path(fc.path).stem.lower()
            fid = self._file_id(fc.path)
            file_by_stem[stem] = fid

        for t in context.tests:
            from pathlib import Path
            test_stem = Path(t.path).stem.lower()
            # Remove test prefixes/suffixes
            source_stem = (
                test_stem.removeprefix("test_")
                         .removesuffix("_test")
                         .removesuffix(".test")
                         .removesuffix(".spec")
            )
            tid = self._test_id(t.path)
            if source_stem in file_by_stem:
                graph.add_relation_if_exists(
                    KnowledgeRelation(
                        source_id=file_by_stem[source_stem],
                        target_id=tid,
                        relation_type=RelationType.TESTED_BY,
                    )
                )

    def _build_file_dependency_relations(
        self, graph: KnowledgeGraph, context: EngineeringContext
    ) -> None:
        """Mark recently modified files as AFFECTED_BY a runtime event.

        This is the semantic equivalent of Phase A's import edges but for
        the intelligence layer. The actual import graph is owned by Phase A.
        """
        if not context.modified_files:
            return

        for fp in context.modified_files:
            fid = self._file_id(fp)
            if not graph.has_entity(fid):
                continue
            # Check if any runtime event mentioned this file
            for ev_entity in graph.entities_of_type(EntityType.RUNTIME_EVENT):
                if ev_entity.file_path == fp:
                    graph.add_relation_if_exists(
                        KnowledgeRelation(
                            source_id=fid,
                            target_id=ev_entity.entity_id,
                            relation_type=RelationType.AFFECTED_BY,
                        )
                    )
