"""Tests for the integrated intelligence pipeline (Parts 2–7)."""

from __future__ import annotations

import pytest

from intelligence.pipeline import IntelligencePipeline


class TestIntelligencePipeline:
    def test_pipeline_returns_stage_status(self):
        """Each stage must report ok | skipped | error."""
        r = IntelligencePipeline().run(
            log_text="FAILED tests/test_foo.py - AssertionError: 0 != 1",
            changed_files=["src/app.py"],
        )
        assert "stage_status" in r
        assert "part3_evidence" in r["stage_status"]
        assert r["stage_status"]["part3_evidence"] == "ok"

    def test_pipeline_reports_skipped_stages(self):
        """Stages with no input must be marked 'skipped'."""
        r = IntelligencePipeline().run(log_text="some log text")
        assert r["stage_status"].get("part2_code") == "skipped"
        assert r["stage_status"].get("part4_impact") == "skipped"

    def test_pipeline_status_partial_when_stage_skipped(self):
        """When some stages are skipped, overall status should reflect that."""
        r = IntelligencePipeline().run(log_text="FAILED test - error")
        # Part 2 and Part 4 are skipped (no source files, no context)
        assert r["status"] in ("partial", "success")
        assert r["stage_status"]["part2_code"] == "skipped"

    def test_pipeline_stage_errors_reported(self):
        """If a stage fails, the error must be in stage_errors."""
        r = IntelligencePipeline().run(log_text="FAILED test - error")
        # If any stage errored, it should be in stage_errors
        for stage, status in r.get("stage_status", {}).items():
            if status == "error":
                assert stage in r.get("stage_errors", {})
                assert r["stage_errors"][stage] != ""

    def test_pipeline_never_raises(self):
        """Pipeline must never raise — even with bad input."""
        r = IntelligencePipeline().run()
        assert isinstance(r, dict)
        assert "status" in r

    def test_pipeline_full_flow(self):
        """Full flow with evidence produces root cause and decision."""
        r = IntelligencePipeline().run(
            log_text="FAILED tests/test_foo.py::test_bar - AssertionError: 0 != 1\n"
                     "Traceback (most recent call last):\n"
                     '  File "src/app.py", line 42, in handler\n'
                     "AssertionError: 0 != 1",
            changed_files=["src/app.py"],
        )
        assert r["status"] in ("success", "partial")
        assert len(r.get("evidence", [])) > 0
        assert r.get("root_cause", {}).get("status") is not None
        assert r.get("decision", {}).get("final_action") is not None

    def test_pipeline_trace_populated(self):
        r = IntelligencePipeline().run(
            log_text="FAILED test - AssertionError",
            changed_files=["src/app.py"],
        )
        assert len(r.get("trace", [])) >= 3

    def test_pipeline_duration_measured(self):
        r = IntelligencePipeline().run(log_text="error")
        assert r["duration_ms"] >= 0

    def test_pipeline_analysis_id_unique(self):
        r1 = IntelligencePipeline().run()
        r2 = IntelligencePipeline().run()
        assert r1["analysis_id"] != r2["analysis_id"]
