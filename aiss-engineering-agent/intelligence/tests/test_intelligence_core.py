"""Tests for IntelligenceCore initialization, lifecycle, and analyze()."""

from __future__ import annotations

import pytest

from intelligence.core.intelligence_core import IntelligenceCore, IntelligenceCoreError
from intelligence.core.lifecycle import LifecycleState
from intelligence.interfaces.intelligence_protocol import IntelligenceCoreProtocol


class TestIntelligenceCoreInit:
    def test_starts_uninitialized(self, test_cfg):
        core = IntelligenceCore(cfg=test_cfg)
        assert core.state == LifecycleState.UNINITIALIZED
        assert not core.is_ready

    def test_initialize_transitions_to_ready(self, test_cfg):
        core = IntelligenceCore(cfg=test_cfg)
        core.initialize()
        assert core.state == LifecycleState.READY
        assert core.is_ready
        core.shutdown()

    def test_initialize_is_idempotent(self, test_cfg):
        core = IntelligenceCore(cfg=test_cfg)
        core.initialize()
        core.initialize()   # second call — should not raise
        assert core.is_ready
        core.shutdown()

    def test_shutdown_transitions_to_shut_down(self, test_cfg):
        core = IntelligenceCore(cfg=test_cfg)
        core.initialize()
        core.shutdown()
        assert core.state == LifecycleState.SHUT_DOWN

    def test_conforms_to_protocol(self, core):
        assert isinstance(core, IntelligenceCoreProtocol)

    def test_get_status_returns_dict(self, core):
        status = core.get_status()
        assert isinstance(status, dict)
        assert status["is_ready"] is True
        assert "config" in status


class TestIntelligenceCoreAnalyze:
    def test_analyze_not_ready_returns_error(self, test_cfg):
        core = IntelligenceCore(cfg=test_cfg)
        # Not initialized
        result = core.analyze({"files": []})
        assert result["status"] == "error"
        assert result["confidence"] == 0.0

    def test_analyze_empty_dict_returns_error(self, core):
        result = core.analyze({})
        assert result["status"] == "error"

    def test_analyze_non_dict_returns_error(self, core):
        result = core.analyze("not a dict")  # type: ignore[arg-type]
        assert result["status"] == "error"

    def test_analyze_minimal_context_returns_result(self, core, minimal_context):
        raw = minimal_context.model_dump()
        result = core.analyze(raw)
        assert "operation_id" in result
        assert result["status"] in ("success", "inconclusive", "error")
        assert isinstance(result["confidence"], float)
        assert 0.0 <= result["confidence"] <= 1.0

    def test_analyze_rich_context_succeeds(self, core, rich_context):
        raw = rich_context.model_dump()
        result = core.analyze(raw)
        assert result["status"] in ("success", "inconclusive")
        assert result["confidence_band"] in ("HIGH", "MEDIUM", "LOW", "INSUFFICIENT")
        assert isinstance(result["hypotheses"], list)
        assert isinstance(result["reasoning_trace"], list)
        assert len(result["reasoning_trace"]) > 0

    def test_analyze_returns_operation_id(self, core, minimal_context):
        result = core.analyze(minimal_context.model_dump())
        assert result["operation_id"]
        assert len(result["operation_id"]) == 36  # UUID format

    def test_analyze_two_calls_different_ids(self, core, minimal_context):
        r1 = core.analyze(minimal_context.model_dump())
        r2 = core.analyze(minimal_context.model_dump())
        assert r1["operation_id"] != r2["operation_id"]

    def test_analyze_deterministic(self, core, minimal_context):
        """Same input twice must produce same hypothesis ranking."""
        raw = minimal_context.model_dump()
        r1 = core.analyze(raw)
        r2 = core.analyze(raw)
        h1 = [h["hypothesis_id"] for h in r1["hypotheses"]]
        h2 = [h["hypothesis_id"] for h in r2["hypotheses"]]
        assert h1 == h2

    def test_analyze_error_context_detects_failure(self, core, error_context):
        result = core.analyze(error_context.model_dump())
        assert result["status"] in ("success", "inconclusive")
        hyp_ids = [h["hypothesis_id"] for h in result["hypotheses"]]
        assert any("runtime_failure" in hid or "test_regression" in hid or
                   "failure" in hid for hid in hyp_ids)
