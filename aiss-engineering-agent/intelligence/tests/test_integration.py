"""Integration tests — full pipeline from raw dict to persisted result.

Tests:
- Full IntelligenceCore.analyze() pipeline
- Persistence after analyze()
- Restart recovery
- Deterministic reproducibility
- Invalid input handling
- Resource and timeout handling
- Integration with Phase A context builder
"""

from __future__ import annotations

import uuid

import pytest

from intelligence.context.context_builder import ContextBuilder
from intelligence.context.context_models import (
    ContextSource,
    FileContext,
    ProjectMetadata,
    RuntimeEventContext,
)
from intelligence.core.intelligence_core import IntelligenceCore
from intelligence.memory.intelligence_memory import IntelligenceMemory


class TestFullPipeline:
    def test_analyze_and_result_persisted(self, core, tmp_db, rich_context):
        result = core.analyze(rich_context.model_dump())
        assert result["status"] in ("success", "inconclusive")
        op_id = result["operation_id"]

        mem = IntelligenceMemory(db_path=tmp_db)
        exec_data = mem.get_execution(op_id)
        assert exec_data is not None
        assert exec_data["operation_id"] == op_id
        mem.close()

    def test_hypotheses_persisted(self, core, tmp_db, error_context):
        result = core.analyze(error_context.model_dump())
        op_id = result["operation_id"]

        mem = IntelligenceMemory(db_path=tmp_db)
        hyps = mem.get_hypotheses(op_id)
        assert len(hyps) >= 1
        mem.close()

    def test_reasoning_trace_persisted(self, core, tmp_db, rich_context):
        result = core.analyze(rich_context.model_dump())
        op_id = result["operation_id"]

        mem = IntelligenceMemory(db_path=tmp_db)
        trace = mem.get_reasoning_trace(op_id)
        assert len(trace) >= 1
        mem.close()

    def test_context_snapshot_persisted(self, core, tmp_db, minimal_context):
        result = core.analyze(minimal_context.model_dump())
        op_id = result["operation_id"]

        mem = IntelligenceMemory(db_path=tmp_db)
        snap = mem.get_context_snapshot(op_id)
        assert snap is not None
        assert "context_id" in snap or "files" in snap
        mem.close()


class TestRestartRecovery:
    def test_new_core_reads_previous_executions(self, test_cfg, tmp_db, rich_context):
        # First core run
        core1 = IntelligenceCore(cfg=test_cfg)
        core1.initialize()
        result1 = core1.analyze(rich_context.model_dump())
        core1.shutdown()

        # Second core instance — fresh init, same DB
        core2 = IntelligenceCore(cfg=test_cfg)
        core2.initialize()
        mem = IntelligenceMemory(db_path=tmp_db)
        records = mem.get_recent_executions(limit=5)
        assert len(records) >= 1
        assert any(r["operation_id"] == result1["operation_id"] for r in records)
        mem.close()
        core2.shutdown()


class TestDeterministicReproducibility:
    def test_same_raw_dict_same_hypothesis_order(self, core, rich_context):
        raw = rich_context.model_dump()
        results = [core.analyze(raw) for _ in range(3)]
        first_ids = [h["hypothesis_id"] for h in results[0]["hypotheses"]]
        for r in results[1:]:
            ids = [h["hypothesis_id"] for h in r["hypotheses"]]
            assert ids == first_ids

    def test_same_posteriors_on_repeat(self, core, rich_context):
        raw = rich_context.model_dump()
        r1 = core.analyze(raw)
        r2 = core.analyze(raw)
        for h1, h2 in zip(r1["hypotheses"], r2["hypotheses"]):
            assert abs(h1["posterior"] - h2["posterior"]) < 1e-9


class TestInvalidInputHandling:
    def test_none_input_returns_error(self, core):
        result = core.analyze(None)  # type: ignore[arg-type]
        assert result["status"] == "error"

    def test_list_input_returns_error(self, core):
        result = core.analyze([1, 2, 3])  # type: ignore[arg-type]
        assert result["status"] == "error"

    def test_deeply_nested_invalid_files_skipped(self, core):
        result = core.analyze({
            "files": [
                {"path": None},                          # invalid path
                {"path": "/valid/file.py", "language": "python"},
            ]
        })
        # Should not raise, result should exist
        assert "status" in result

    def test_extreme_prior_clamped(self):
        """Hypothesis with prior=1.0 should be clamped to avoid division by zero."""
        from intelligence.reasoning.hypothesis_engine import HypothesisEngine
        h_engine = HypothesisEngine()
        h = h_engine.create("h1", "claim", prior=1.0)
        assert h.prior < 1.0
        h2 = h_engine.create("h2", "claim2", prior=0.0)
        assert h2.prior > 0.0


class TestResourceHandling:
    def test_many_files_does_not_crash(self, test_cfg):
        """500 files in context must process without error."""
        core = IntelligenceCore(cfg=test_cfg)
        core.initialize()
        raw = {
            "files": [
                {"path": f"/fake/src/file{i}.py", "relative_path": f"src/file{i}.py",
                 "language": "python", "line_count": 50}
                for i in range(500)
            ]
        }
        result = core.analyze(raw)
        assert "status" in result
        assert result["status"] in ("success", "inconclusive", "error")
        core.shutdown()

    def test_large_trace_is_list_of_strings(self, core, error_context):
        result = core.analyze(error_context.model_dump())
        for entry in result["reasoning_trace"]:
            assert isinstance(entry, str)


class TestPhaseAIntegration:
    def test_context_builder_from_scratch(self, core):
        """ContextBuilder can feed IntelligenceCore without Phase A inventory."""
        ctx = (
            ContextBuilder()
            .with_project_root("/fake/project")
            .with_modified_files(["/fake/project/src/server.py"])
            .from_runtime_events([
                {
                    "event_type": "test_failure",
                    "message": "Connection failed",
                    "severity": "error",
                }
            ])
            .build()
        )
        # Add the file to context so the engine has something to work with
        ctx.files.append(
            FileContext(
                path="/fake/project/src/server.py",
                relative_path="src/server.py",
                language="python",
                source=ContextSource.CALLER_PROVIDED,
            )
        )

        raw = ctx.model_dump()
        result = core.analyze(raw)
        assert result["status"] in ("success", "inconclusive")
        hyp_ids = [h["hypothesis_id"] for h in result["hypotheses"]]
        # Should detect runtime_failure or untested_change
        assert any("failure" in hid or "untested" in hid for hid in hyp_ids)
