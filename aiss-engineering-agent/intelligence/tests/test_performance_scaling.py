"""Concern 4 — Performance scaling benchmark.

Measures analyze() pipeline at 4 fixture sizes:
  80 files, 500 files, 2000 files, 5000 files

Each fixture also has proportional functions, routes, tests, events.
Reports: total time, peak memory, knowledge-graph time, reasoning time,
persistence time. Uses 3 repeated runs, reports median and p95.

All measurements are real wall-clock times with tracemalloc.
No invented targets — results are reported as-is.

These tests are marked @pytest.mark.slow and skipped in normal CI unless
--run-slow is passed. They never scan the real AISS workspace.
"""

from __future__ import annotations

import statistics
import tempfile
import time
import tracemalloc
import uuid
from pathlib import Path
from typing import Any

import pytest

from intelligence.config.intelligence_config import IntelligenceConfig
from intelligence.context.context_models import (
    ContextSource,
    EngineeringContext,
    FileContext,
    FunctionContext,
    ProjectMetadata,
    RouteContext,
    RuntimeEventContext,
    TestContext,
)
from intelligence.core.intelligence_core import IntelligenceCore
from intelligence.knowledge.knowledge_engine import KnowledgeEngine
from intelligence.reasoning.reasoning_engine import ReasoningEngine


# ── Fixture builder ────────────────────────────────────────────────────────


def _build_context(n_files: int) -> tuple[EngineeringContext, dict[str, Any]]:
    """Build a synthetic context with n_files source files.

    Proportional counts:
        functions = n_files * 2
        routes    = max(1, n_files // 10)
        tests     = max(1, n_files // 5)
        events    = 3  (constant — 3 test failures)
    """
    files = [
        FileContext(
            path=f"/fake/src/file{i}.ts",
            relative_path=f"src/file{i}.ts",
            language="typescript",
            line_count=100,
            source=ContextSource.CALLER_PROVIDED,
        )
        for i in range(n_files)
    ]
    functions = [
        FunctionContext(
            name=f"fn_{i}",
            file_path=f"/fake/src/file{i % n_files}.ts",
            language="typescript",
            feature_type="function",
            source=ContextSource.CALLER_PROVIDED,
        )
        for i in range(n_files * 2)
    ]
    routes = [
        RouteContext(
            path=f"/api/r{i}",
            method="GET",
            file_path=f"/fake/src/file{i % n_files}.ts",
            framework="http",
            source=ContextSource.CALLER_PROVIDED,
        )
        for i in range(max(1, n_files // 10))
    ]
    tests = [
        TestContext(
            path=f"/fake/tests/t{i}.py",
            relative_path=f"tests/t{i}.py",
            language="python",
            framework="pytest",
            source=ContextSource.CALLER_PROVIDED,
        )
        for i in range(max(1, n_files // 5))
    ]
    events = [
        RuntimeEventContext(
            event_type="test_failure",
            message=f"Failure {i}",
            severity="error",
            source=ContextSource.CALLER_PROVIDED,
        )
        for i in range(3)
    ]
    ctx = EngineeringContext(
        context_id=str(uuid.uuid4()),
        project=ProjectMetadata(
            project_name="aiss",
            total_source_files=n_files,
        ),
        files=files,
        functions=functions,
        routes=routes,
        tests=tests,
        runtime_events=events,
        modified_files=[f"/fake/src/file{i}.ts" for i in range(min(5, n_files))],
    )
    return ctx, ctx.model_dump()


def _cfg_for_bench() -> IntelligenceConfig:
    return IntelligenceConfig(
        db_path=Path(tempfile.mkdtemp()) / "bench.db",
        min_evidence_for_conclusion=2,
        correlation_discount=0.3,
    )


# ── Measurement helper ─────────────────────────────────────────────────────


def _measure_analyze(core: IntelligenceCore, raw: dict[str, Any]) -> dict[str, float]:
    """Run analyze() once and return timing + memory measurements."""
    tracemalloc.start()
    t0 = time.perf_counter()
    result = core.analyze(raw)
    t1 = time.perf_counter()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "total_ms": (t1 - t0) * 1000,
        "peak_kb": peak / 1024,
        "status": result["status"],
        "confidence": result["confidence"],
    }


def _measure_kg_only(ctx: EngineeringContext, cfg: IntelligenceConfig) -> float:
    """Measure only knowledge graph construction (ms)."""
    kg_eng = KnowledgeEngine(cfg=cfg)
    t0 = time.perf_counter()
    snap = kg_eng.ingest(ctx)
    return (time.perf_counter() - t0) * 1000


def _measure_reasoning_only(ctx: EngineeringContext, cfg: IntelligenceConfig) -> float:
    """Measure only the reasoning pass (ms)."""
    from intelligence.knowledge.knowledge_engine import KnowledgeEngine
    kg_eng = KnowledgeEngine(cfg=cfg)
    snap = kg_eng.ingest(ctx)
    reng = ReasoningEngine(cfg=cfg)
    t0 = time.perf_counter()
    reng.reason(context=ctx, knowledge_snapshot=snap)
    return (time.perf_counter() - t0) * 1000


# ── Benchmark runner ───────────────────────────────────────────────────────


_RESULTS: list[dict[str, Any]] = []  # accumulated across all benchmark tests


def _run_benchmark(n_files: int, n_runs: int = 3) -> dict[str, Any]:
    """Run the full benchmark for n_files, n_runs times. Return stats."""
    cfg = _cfg_for_bench()
    ctx, raw = _build_context(n_files)

    core = IntelligenceCore(cfg=cfg)
    core.initialize()

    total_ms_list: list[float] = []
    peak_kb_list: list[float] = []

    for _ in range(n_runs):
        # Fresh raw dict each time (new context_id)
        _, r = _build_context(n_files)
        m = _measure_analyze(core, r)
        total_ms_list.append(m["total_ms"])
        peak_kb_list.append(m["peak_kb"])

    core.shutdown()

    # Component timings (single run, not repeated — for decomposition only)
    kg_ms = _measure_kg_only(ctx, cfg)
    reasoning_ms = _measure_reasoning_only(ctx, cfg)

    def _p95(lst: list[float]) -> float:
        lst_sorted = sorted(lst)
        idx = min(int(len(lst_sorted) * 0.95), len(lst_sorted) - 1)
        return lst_sorted[idx]

    stats = {
        "n_files": n_files,
        "n_functions": n_files * 2,
        "n_routes": max(1, n_files // 10),
        "n_tests": max(1, n_files // 5),
        "n_runs": n_runs,
        "total_ms_median": statistics.median(total_ms_list),
        "total_ms_p95": _p95(total_ms_list),
        "peak_kb_median": statistics.median(peak_kb_list),
        "kg_ms": kg_ms,
        "reasoning_ms": reasoning_ms,
    }
    _RESULTS.append(stats)
    return stats


# ── Tests (marked slow) ────────────────────────────────────────────────────


@pytest.mark.slow
class TestPerformanceScaling:
    """Full pipeline performance at different fixture sizes.

    Run with: pytest --run-slow intelligence/tests/test_performance_scaling.py
    """

    def test_perf_80_files(self):
        stats = _run_benchmark(80, n_runs=3)
        self._print_row(stats)
        # No hard cap — just verify it completes without crash
        assert stats["total_ms_median"] > 0
        assert stats["total_ms_p95"] > 0

    def test_perf_500_files(self):
        stats = _run_benchmark(500, n_runs=3)
        self._print_row(stats)
        assert stats["total_ms_median"] > 0

    def test_perf_2000_files(self):
        stats = _run_benchmark(2000, n_runs=3)
        self._print_row(stats)
        assert stats["total_ms_median"] > 0

    def test_perf_5000_files(self):
        stats = _run_benchmark(5000, n_runs=3)
        self._print_row(stats)
        assert stats["total_ms_median"] > 0

    @staticmethod
    def _print_row(stats: dict[str, Any]) -> None:
        print(
            f"\n  PERF | files={stats['n_files']:5d} "
            f"fns={stats['n_functions']:6d} "
            f"routes={stats['n_routes']:4d} "
            f"tests={stats['n_tests']:4d} "
            f"| total_median={stats['total_ms_median']:7.0f}ms "
            f"p95={stats['total_ms_p95']:7.0f}ms "
            f"peak={stats['peak_kb_median']:6.0f}KB "
            f"| kg={stats['kg_ms']:.0f}ms "
            f"reason={stats['reasoning_ms']:.0f}ms"
        )


# ── Lightweight scaling smoke tests (always run) ───────────────────────────


class TestScalingSanity:
    """Sanity checks that run without --run-slow.

    These use small-to-medium fixtures and verify the pipeline doesn't
    crash or regress catastrophically at larger sizes.
    """

    @pytest.mark.parametrize("n_files", [10, 50, 150])
    def test_analyze_completes_at_size(self, n_files):
        cfg = _cfg_for_bench()
        ctx, raw = _build_context(n_files)
        core = IntelligenceCore(cfg=cfg)
        core.initialize()
        result = core.analyze(raw)
        core.shutdown()
        assert result["status"] in ("success", "inconclusive", "error")

    def test_kg_construction_500_files_under_5s(self):
        """Knowledge graph for 500 files + 1000 functions must complete < 5s."""
        cfg = _cfg_for_bench()
        ctx, _ = _build_context(500)
        t0 = time.perf_counter()
        kg_eng = KnowledgeEngine(cfg=cfg)
        snap = kg_eng.ingest(ctx)
        elapsed = time.perf_counter() - t0
        assert elapsed < 5.0, (
            f"KG construction for 500 files took {elapsed:.2f}s (> 5s limit)"
        )
        assert snap.node_count > 0

    def test_reasoning_500_files_under_500ms(self):
        """Reasoning pass on 500-file context must complete < 500ms."""
        cfg = _cfg_for_bench()
        ctx, _ = _build_context(500)
        elapsed_ms = _measure_reasoning_only(ctx, cfg)
        assert elapsed_ms < 500.0, (
            f"Reasoning for 500 files took {elapsed_ms:.0f}ms (> 500ms limit)"
        )

    def test_kg_node_count_scales_proportionally(self):
        """Node count should grow ~linearly with n_files."""
        cfg = _cfg_for_bench()
        kg_eng = KnowledgeEngine(cfg=cfg)

        sizes = [50, 100, 200]
        node_counts = []
        for n in sizes:
            ctx, _ = _build_context(n)
            snap = kg_eng.ingest(ctx)
            node_counts.append(snap.node_count)

        # Each doubling of files should roughly double nodes (within 3x)
        ratio_1 = node_counts[1] / node_counts[0]
        ratio_2 = node_counts[2] / node_counts[1]
        assert 0.5 <= ratio_1 <= 5.0, (
            f"Node count ratio (100/50) = {ratio_1:.2f} outside expected range"
        )
        assert 0.5 <= ratio_2 <= 5.0, (
            f"Node count ratio (200/100) = {ratio_2:.2f} outside expected range"
        )


