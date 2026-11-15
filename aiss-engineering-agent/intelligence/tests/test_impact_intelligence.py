"""Tests for Part 4 — Dependency & Impact Intelligence."""

from __future__ import annotations

import pytest

from intelligence.impact.dependency_graph import (
    ChangeImpactAnalyzer,
    ChangeRiskAnalyzer,
    IncrementalGraphUpdater,
    SelectionEngine,
    UnifiedDependencyGraph,
)
from intelligence.impact.impact_models import EdgeType, NodeType


# ── Graph integrity tests ──────────────────────────────────────────────────


class TestUnifiedDependencyGraph:
    def test_add_and_retrieve_node(self):
        g = UnifiedDependencyGraph()
        g.add_node("n1", NodeType.FUNCTION, name="foo", file_path="a.py")
        assert g.has_node("n1")

    def test_add_edge_requires_both_nodes(self):
        g = UnifiedDependencyGraph()
        g.add_node("n1", NodeType.FUNCTION)
        # n2 doesn't exist — edge should be silently skipped
        g.add_edge("n1", "n2", EdgeType.CALLS)
        assert g.edge_count == 0

    def test_valid_edge_added(self):
        g = UnifiedDependencyGraph()
        g.add_node("n1", NodeType.FUNCTION)
        g.add_node("n2", NodeType.FUNCTION)
        g.add_edge("n1", "n2", EdgeType.CALLS)
        assert g.edge_count == 1

    def test_nodes_of_type(self):
        g = UnifiedDependencyGraph()
        g.add_node("f1", NodeType.FUNCTION)
        g.add_node("f2", NodeType.FUNCTION)
        g.add_node("t1", NodeType.TEST)
        fns = g.nodes_of_type(NodeType.FUNCTION)
        tests = g.nodes_of_type(NodeType.TEST)
        assert len(fns) == 2
        assert len(tests) == 1

    def test_remove_node_clears_edges(self):
        g = UnifiedDependencyGraph()
        g.add_node("a", NodeType.FILE)
        g.add_node("b", NodeType.FILE)
        g.add_edge("a", "b", EdgeType.IMPORTS)
        g.remove_node("a")
        assert not g.has_node("a")

    def test_find_path_returns_empty_when_disconnected(self):
        g = UnifiedDependencyGraph()
        g.add_node("x", NodeType.FILE)
        g.add_node("y", NodeType.FILE)
        path = g.find_path("x", "y")
        assert path == []

    def test_find_path_returns_path(self):
        g = UnifiedDependencyGraph()
        g.add_node("a", NodeType.FILE)
        g.add_node("b", NodeType.FILE)
        g.add_node("c", NodeType.FILE)
        g.add_edge("a", "b", EdgeType.IMPORTS)
        g.add_edge("b", "c", EdgeType.IMPORTS)
        path = g.find_path("a", "c")
        assert len(path) >= 2

    def test_snapshot_version_reflects_counts(self):
        g = UnifiedDependencyGraph()
        g.add_node("n1", NodeType.FILE)
        g.add_node("n2", NodeType.FILE)
        g.add_edge("n1", "n2", EdgeType.IMPORTS)
        v = g.snapshot_version()
        assert v.node_count == 2
        assert v.edge_count == 1


# ── Change impact analysis tests ───────────────────────────────────────────


class TestChangeImpactAnalyzer:
    def _make_graph_with_chain(self) -> UnifiedDependencyGraph:
        g = UnifiedDependencyGraph()
        for n, t in [("fn_a", NodeType.FUNCTION), ("fn_b", NodeType.FUNCTION),
                     ("fn_c", NodeType.FUNCTION), ("test_x", NodeType.TEST)]:
            g.add_node(n, t)
        g.add_edge("fn_b", "fn_a", EdgeType.CALLS)   # b depends on a
        g.add_edge("fn_c", "fn_b", EdgeType.CALLS)   # c depends on b
        g.add_edge("test_x", "fn_a", EdgeType.TESTS) # test covers a
        return g

    def test_direct_dependents_found(self):
        g = self._make_graph_with_chain()
        analyzer = ChangeImpactAnalyzer(g)
        report = analyzer.analyze(["fn_a"])
        assert "fn_b" in report.direct_dependents

    def test_transitive_dependents_found(self):
        g = self._make_graph_with_chain()
        analyzer = ChangeImpactAnalyzer(g)
        report = analyzer.analyze(["fn_a"])
        all_affected = set(report.direct_dependents) | set(report.transitive_dependents)
        assert "fn_c" in all_affected

    def test_affected_tests_identified(self):
        g = self._make_graph_with_chain()
        analyzer = ChangeImpactAnalyzer(g)
        report = analyzer.analyze(["fn_a"])
        all_tests = set(report.affected_tests)
        assert "test_x" in all_tests

    def test_no_impact_for_isolated_node(self):
        g = UnifiedDependencyGraph()
        g.add_node("isolated", NodeType.FUNCTION)
        report = ChangeImpactAnalyzer(g).analyze(["isolated"])
        assert report.impact_radius == 0

    def test_impact_paths_traced(self):
        g = self._make_graph_with_chain()
        report = ChangeImpactAnalyzer(g).analyze(["fn_a"])
        assert len(report.impact_paths) >= 1
        assert report.impact_paths[0].path_length >= 1


# ── Test impact selection tests ────────────────────────────────────────────


class TestSelectionEngine:
    def test_directly_related_tests_selected(self):
        g = UnifiedDependencyGraph()
        g.add_node("fn_a", NodeType.FUNCTION)
        g.add_node("test_a", NodeType.TEST)
        g.add_edge("test_a", "fn_a", EdgeType.TESTS)
        impact = ChangeImpactAnalyzer(g).analyze(["fn_a"])
        plan = SelectionEngine(g).select(["fn_a"], impact)
        assert "test_a" in plan.directly_related_tests

    def test_no_tests_documented_honestly(self):
        g = UnifiedDependencyGraph()
        g.add_node("fn_x", NodeType.FUNCTION)
        impact = ChangeImpactAnalyzer(g).analyze(["fn_x"])
        plan = SelectionEngine(g).select(["fn_x"], impact)
        assert plan.coverage_completeness == "none"
        assert any("No tests" in r for r in plan.selection_reasoning)

    def test_selection_reasoning_populated(self):
        g = UnifiedDependencyGraph()
        g.add_node("fn_a", NodeType.FUNCTION)
        g.add_node("test_a", NodeType.TEST)
        g.add_edge("test_a", "fn_a", EdgeType.TESTS)
        impact = ChangeImpactAnalyzer(g).analyze(["fn_a"])
        plan = SelectionEngine(g).select(["fn_a"], impact)
        assert len(plan.selection_reasoning) >= 1


# ── Risk analysis tests ────────────────────────────────────────────────────


class TestChangeRiskAnalyzer:
    def test_risk_score_between_0_and_1(self):
        g = UnifiedDependencyGraph()
        g.add_node("fn_a", NodeType.FUNCTION)
        impact = ChangeImpactAnalyzer(g).analyze(["fn_a"])
        plan = SelectionEngine(g).select(["fn_a"], impact)
        report = ChangeRiskAnalyzer(g).analyze(["fn_a"], impact, plan)
        assert 0.0 <= report.risk_score <= 1.0

    def test_many_affected_entities_raises_risk(self):
        g = UnifiedDependencyGraph()
        g.add_node("core", NodeType.FUNCTION)
        for i in range(60):
            nid = f"dep_{i}"
            g.add_node(nid, NodeType.FUNCTION)
            g.add_edge(nid, "core", EdgeType.CALLS)
        impact = ChangeImpactAnalyzer(g).analyze(["core"])
        plan = SelectionEngine(g).select(["core"], impact)
        report = ChangeRiskAnalyzer(g).analyze(["core"], impact, plan)
        assert report.risk_score > 0.3

    def test_risk_factors_documented(self):
        g = UnifiedDependencyGraph()
        g.add_node("fn", NodeType.FUNCTION)
        impact = ChangeImpactAnalyzer(g).analyze(["fn"])
        plan = SelectionEngine(g).select(["fn"], impact)
        report = ChangeRiskAnalyzer(g).analyze(["fn"], impact, plan)
        assert len(report.risk_factors) >= 1
        for f in report.risk_factors:
            assert f.weight > 0


# ── Incremental updater tests ──────────────────────────────────────────────


class TestIncrementalGraphUpdater:
    def test_deleted_file_removes_nodes(self, tmp_path):
        f = tmp_path / "source.py"
        f.write_text("def foo(): pass\n", encoding="utf-8")
        g = UnifiedDependencyGraph()
        g.add_node("fn:foo", NodeType.FUNCTION, file_path=str(f))

        updater = IncrementalGraphUpdater(g)
        # Simulate deletion
        f.unlink()
        result = updater.update([str(f)])
        assert result["removed"] == 1
        assert not g.has_node("fn:foo")

    def test_unchanged_file_not_updated(self, tmp_path):
        f = tmp_path / "source.py"
        f.write_text("def foo(): pass\n", encoding="utf-8")
        g = UnifiedDependencyGraph()
        updater = IncrementalGraphUpdater(g)
        result1 = updater.update([str(f)])
        result2 = updater.update([str(f)])
        assert result2["unchanged"] == 1
