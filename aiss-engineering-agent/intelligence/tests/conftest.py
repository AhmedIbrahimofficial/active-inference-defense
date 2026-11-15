"""Shared fixtures for intelligence subsystem tests.

Uses synthetic temporary project data — never scans the real AISS repository.
"""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path
from typing import Any

import pytest

from intelligence.config.intelligence_config import IntelligenceConfig
from intelligence.context.context_models import (
    EngineeringContext,
    FileContext,
    FunctionContext,
    ProjectMetadata,
    RouteContext,
    RuntimeEventContext,
    TestContext,
    ContextSource,
)
from intelligence.core.intelligence_core import IntelligenceCore


# ── Slow test opt-in ───────────────────────────────────────────────────────

def pytest_addoption(parser: Any) -> None:
    """Add --run-slow option to run performance benchmarks."""
    try:
        parser.addoption(
            "--run-slow",
            action="store_true",
            default=False,
            help="Run slow performance benchmark tests",
        )
    except ValueError:
        pass  # option already registered


def pytest_collection_modifyitems(config: Any, items: Any) -> None:
    """Skip @pytest.mark.slow tests unless --run-slow is passed."""
    if not config.getoption("--run-slow", default=False):
        skip_slow = pytest.mark.skip(reason="Pass --run-slow to run performance benchmarks")
        for item in items:
            if "slow" in item.keywords:
                item.add_marker(skip_slow)


# ── Database fixture ───────────────────────────────────────────────────────

@pytest.fixture()
def tmp_db(tmp_path: Path) -> Path:
    """Temporary SQLite database path — isolated per test."""
    return tmp_path / "test_intelligence.db"


@pytest.fixture()
def test_cfg(tmp_db: Path) -> IntelligenceConfig:
    """IntelligenceConfig pointing at the temporary database."""
    return IntelligenceConfig(
        db_path=tmp_db,
        min_evidence_for_conclusion=2,
        high_confidence_threshold=0.75,
        low_confidence_threshold=0.35,
        max_hypotheses=10,
        contradiction_penalty=0.4,
        lazy_init=False,
    )


# ── Context fixtures ───────────────────────────────────────────────────────

@pytest.fixture()
def minimal_context() -> EngineeringContext:
    """Minimal valid context with one file."""
    return EngineeringContext(
        context_id=str(uuid.uuid4()),
        project=ProjectMetadata(
            project_name="test_project",
            total_source_files=1,
        ),
        files=[
            FileContext(
                path="/fake/src/app.ts",
                relative_path="src/app.ts",
                language="typescript",
                line_count=50,
                source=ContextSource.CALLER_PROVIDED,
            )
        ],
    )


@pytest.fixture()
def rich_context() -> EngineeringContext:
    """Context with files, functions, routes, tests, and a runtime error."""
    return EngineeringContext(
        context_id=str(uuid.uuid4()),
        project=ProjectMetadata(
            project_name="test_project",
            total_source_files=3,
            total_functions=5,
            total_routes=2,
            total_tests=2,
            languages=["typescript", "python"],
        ),
        files=[
            FileContext(
                path=f"/fake/src/file{i}.ts",
                relative_path=f"src/file{i}.ts",
                language="typescript",
                line_count=100,
                source=ContextSource.CALLER_PROVIDED,
            )
            for i in range(3)
        ],
        functions=[
            FunctionContext(
                name=f"fn_{i}",
                file_path=f"/fake/src/file{i % 3}.ts",
                language="typescript",
                feature_type="function",
                source=ContextSource.CALLER_PROVIDED,
            )
            for i in range(5)
        ],
        routes=[
            RouteContext(path="/api/users", method="GET", file_path="/fake/src/file0.ts",
                         framework="http", source=ContextSource.CALLER_PROVIDED),
            RouteContext(path="/api/items", method="POST", file_path="/fake/src/file1.ts",
                         framework="http", source=ContextSource.CALLER_PROVIDED),
        ],
        tests=[
            TestContext(
                path=f"/fake/tests/test_file{i}.py",
                relative_path=f"tests/test_file{i}.py",
                language="python",
                framework="pytest",
                test_names=[f"test_fn_{i}"],
                source=ContextSource.CALLER_PROVIDED,
            )
            for i in range(2)
        ],
        runtime_events=[
            RuntimeEventContext(
                event_type="test_failure",
                message="AssertionError: expected 200 got 500",
                file_path="/fake/src/file0.ts",
                severity="error",
                source=ContextSource.CALLER_PROVIDED,
            )
        ],
        modified_files=["/fake/src/file0.ts"],
    )


@pytest.fixture()
def error_context() -> EngineeringContext:
    """Context with multiple high-severity errors."""
    return EngineeringContext(
        context_id=str(uuid.uuid4()),
        project=ProjectMetadata(project_name="test_project"),
        files=[
            FileContext(
                path="/fake/src/server.py",
                relative_path="src/server.py",
                language="python",
                source=ContextSource.CALLER_PROVIDED,
            )
        ],
        runtime_events=[
            RuntimeEventContext(
                event_type="runtime_error",
                message="ConnectionRefusedError: port 5432",
                severity="critical",
                source=ContextSource.CALLER_PROVIDED,
            ),
            RuntimeEventContext(
                event_type="test_failure",
                message="TimeoutError in test_db_connect",
                severity="error",
                source=ContextSource.CALLER_PROVIDED,
            ),
        ],
    )


@pytest.fixture()
def core(test_cfg: IntelligenceConfig) -> IntelligenceCore:
    """Initialized IntelligenceCore with temporary database."""
    c = IntelligenceCore(cfg=test_cfg)
    c.initialize()
    yield c
    c.shutdown()
