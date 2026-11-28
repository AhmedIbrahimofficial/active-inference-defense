"""Shared test fixtures for the AISS Engineering Agent test suite."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path

import pytest

# Make the agent modules importable by adding the aiss-engineering-agent dir to sys.path
_AGENT_DIR = str(Path(__file__).resolve().parent.parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from config import AgentConfig  # noqa: E402
from discovery.dependency_analyzer import DependencyAnalyzer  # noqa: E402
from discovery.feature_discovery import FeatureDiscovery  # noqa: E402
from discovery.route_discovery import RouteDiscovery  # noqa: E402
from discovery.source_scanner import SourceScanner  # noqa: E402
from memory.engineering_memory import EngineeringMemory  # noqa: E402
from registry.feature_registry import FeatureRegistry  # noqa: E402
from reporting.health_reporter import HealthReporter  # noqa: E402
from testing.test_orchestrator import TestOrchestrator  # noqa: E402


@pytest.fixture
def project_root() -> Path:
    """The AISS repository root."""
    return Path(__file__).resolve().parent.parent.parent


@pytest.fixture
def agent_config(project_root: Path, tmp_path: Path) -> AgentConfig:
    """A config with a temporary database."""
    cfg = AgentConfig(
        project_root=project_root,
        db_path=tmp_path / "test_engineering.db",
    )
    return cfg


@pytest.fixture
def source_scanner(agent_config: AgentConfig) -> SourceScanner:
    """A SourceScanner with the test config."""
    return SourceScanner(cfg=agent_config)


@pytest.fixture
def feature_discovery() -> FeatureDiscovery:
    """A FeatureDiscovery instance."""
    return FeatureDiscovery()


@pytest.fixture
def route_discovery() -> RouteDiscovery:
    """A RouteDiscovery instance."""
    return RouteDiscovery()


@pytest.fixture
def dependency_analyzer(agent_config: AgentConfig) -> DependencyAnalyzer:
    """A DependencyAnalyzer instance."""
    return DependencyAnalyzer()


@pytest.fixture
def test_orchestrator(agent_config: AgentConfig) -> TestOrchestrator:
    """A TestOrchestrator instance."""
    return TestOrchestrator()


@pytest.fixture
def health_reporter() -> HealthReporter:
    """A HealthReporter instance."""
    return HealthReporter()


@pytest.fixture
def feature_registry(tmp_path: Path) -> Generator[FeatureRegistry, None, None]:
    """A FeatureRegistry with a temporary database."""
    registry = FeatureRegistry(db_path=tmp_path / "test_registry.db")
    yield registry
    registry.close()


@pytest.fixture
def engineering_memory(tmp_path: Path) -> Generator[EngineeringMemory, None, None]:
    """An EngineeringMemory with a temporary database."""
    memory = EngineeringMemory(db_path=tmp_path / "test_memory.db")
    yield memory
    memory.close()


# ── Digital Twin singleton reset ──────────────────────────────────────────────
# Prevents the Module 1.0 service singleton (populated with the real project
# root during test_digital_twin.py) from leaking into test_digital_twin_live.py
# which creates its own isolated DigitalTwinService per fixture.


@pytest.fixture(autouse=True)
def _reset_twin_singleton():
    """Reset the global DigitalTwinService singleton before every test.

    This prevents cross-module contamination when both test files run in the
    same pytest process (e.g., combined -k runs).
    """
    try:
        from digital_twin.service import reset_service
        reset_service()
    except Exception:
        pass
    yield
    try:
        from digital_twin.service import reset_service
        reset_service()
    except Exception:
        pass
