"""Tests for ContextEngine validation and ContextBuilder."""

from __future__ import annotations

import pytest

from intelligence.context.context_builder import ContextBuilder
from intelligence.context.context_engine import ContextEngine, ContextValidationError
from intelligence.context.context_models import (
    ContextSource,
    EngineeringContext,
    FileContext,
    RuntimeEventContext,
)


@pytest.fixture()
def engine(test_cfg):
    return ContextEngine(cfg=test_cfg)


class TestContextEngineValidation:
    def test_rejects_non_dict(self, engine):
        with pytest.raises(ContextValidationError):
            engine.validate_and_build("not a dict")  # type: ignore

    def test_rejects_empty_dict(self, engine):
        with pytest.raises(ContextValidationError):
            engine.validate_and_build({})

    def test_accepts_minimal_dict(self, engine):
        ctx = engine.validate_and_build({"files": []})
        assert isinstance(ctx, EngineeringContext)

    def test_assigns_context_id(self, engine):
        ctx = engine.validate_and_build({"files": []})
        assert ctx.context_id
        assert len(ctx.context_id) == 36

    def test_skips_invalid_file_entry(self, engine):
        ctx = engine.validate_and_build({
            "files": [
                {"path": "/valid/file.py", "language": "python"},
                "not_a_dict",
                {"language": "python"},   # missing path
            ]
        })
        assert len(ctx.files) == 1
        assert len(ctx.validation_warnings) >= 1

    def test_ingests_project_metadata(self, engine):
        ctx = engine.validate_and_build({
            "project": {
                "project_name": "myapp",
                "total_source_files": 42,
                "languages": ["python", "typescript"],
            }
        })
        assert ctx.project.project_name == "myapp"
        assert ctx.project.total_source_files == 42
        assert "python" in ctx.project.languages

    def test_ingests_runtime_events(self, engine):
        ctx = engine.validate_and_build({
            "runtime_events": [
                {
                    "event_type": "test_failure",
                    "message": "test failed",
                    "severity": "error",
                }
            ]
        })
        assert len(ctx.runtime_events) == 1
        assert ctx.runtime_events[0].event_type == "test_failure"

    def test_ingests_modified_files(self, engine):
        ctx = engine.validate_and_build({
            "modified_files": ["/src/a.py", "/src/b.py"]
        })
        assert len(ctx.modified_files) == 2

    def test_invalid_runtime_events_warns(self, engine):
        ctx = engine.validate_and_build({
            "runtime_events": "not_a_list"
        })
        assert len(ctx.validation_warnings) >= 1

    def test_functions_ingested(self, engine):
        ctx = engine.validate_and_build({
            "functions": [
                {"name": "my_fn", "file_path": "/src/foo.py", "language": "python"}
            ]
        })
        assert len(ctx.functions) == 1
        assert ctx.functions[0].name == "my_fn"

    def test_routes_ingested(self, engine):
        ctx = engine.validate_and_build({
            "routes": [
                {"path": "/api/health", "method": "GET"}
            ]
        })
        assert len(ctx.routes) == 1
        assert ctx.routes[0].path == "/api/health"


class TestContextBuilder:
    def test_build_empty(self):
        ctx = ContextBuilder().build()
        assert isinstance(ctx, EngineeringContext)
        assert ctx.files == []

    def test_with_modified_files(self):
        ctx = (
            ContextBuilder()
            .with_modified_files(["/src/a.py", "/src/b.py"])
            .build()
        )
        assert "/src/a.py" in ctx.modified_files
        assert len(ctx.modified_files) == 2

    def test_from_runtime_events(self):
        ctx = (
            ContextBuilder()
            .from_runtime_events([
                {"event_type": "test_failure", "message": "boom", "severity": "error"}
            ])
            .build()
        )
        assert len(ctx.runtime_events) == 1
        assert ctx.runtime_events[0].severity == "error"

    def test_with_project_root(self):
        ctx = (
            ContextBuilder()
            .with_project_root("/my/project")
            .build()
        )
        assert ctx.project.project_root == "/my/project"

    def test_to_summary_dict(self):
        ctx = ContextBuilder().with_modified_files(["/a.py"]).build()
        summary = ctx.to_summary_dict()
        assert "context_id" in summary
        assert summary["modified_files"] == 1
