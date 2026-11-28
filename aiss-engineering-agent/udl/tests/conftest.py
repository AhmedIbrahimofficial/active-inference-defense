"""Shared fixtures for UDL tests.

Every test uses an isolated tmp_path SQLite database — no shared state
between tests, no pollution of the real aiss_engineering.db.
"""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path

import pytest

# Make the agent modules importable
_AGENT_DIR = str(Path(__file__).resolve().parent.parent.parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

# Set a test API key before importing UDL modules that use auth
import os
os.environ["AISS_UDL_API_KEY"] = "test-udl-api-key-for-pytest-only"

# Now import auth module and patch the singleton key
import udl.auth as _udl_auth
_udl_auth._UDL_API_KEY = "test-udl-api-key-for-pytest-only"


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    """Isolated SQLite database path for each test."""
    return tmp_path / "test_udl.db"


@pytest.fixture
def event_bus(db_path: Path) -> Generator:
    """EventBus with isolated database."""
    from udl.events.bus import EventBus

    bus = EventBus(db_path=db_path)
    yield bus
    bus.close()


@pytest.fixture
def policy_store(db_path: Path, event_bus) -> Generator:
    """PolicyStore with isolated database and event bus."""
    from udl.policy.store import PolicyStore

    store = PolicyStore(db_path=db_path, event_bus=event_bus)
    yield store
    store.close()


@pytest.fixture
def udl_store(db_path: Path) -> Generator:
    """UDLStore with isolated database."""
    from udl.store import UDLStore

    store = UDLStore(db_path=db_path)
    yield store
    store.close()


@pytest.fixture
def ztac(db_path: Path, event_bus, policy_store, udl_store) -> Generator:
    """ZTAC engine with shared infrastructure and udl_store injected."""
    from udl.subsystems.ztac.engine import ZeroTrustAccessControl

    engine = ZeroTrustAccessControl(
        db_path=db_path, event_bus=event_bus,
        policy_store=policy_store, udl_store=udl_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def etd(db_path: Path, event_bus, policy_store) -> Generator:
    """ETD engine (not started — call start() in tests that need background threads)."""
    from udl.subsystems.etd.engine import EndpointThreatDefense

    engine = EndpointThreatDefense(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def dppg(db_path: Path, event_bus, policy_store) -> Generator:
    """DPPG engine."""
    from udl.subsystems.dppg.engine import DataProtectionPrivacyGuard

    engine = DataProtectionPrivacyGuard(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def ndi(db_path: Path, event_bus, policy_store) -> Generator:
    """NDI engine."""
    from udl.subsystems.ndi.engine import NetworkDefenseIntelligence

    engine = NetworkDefenseIntelligence(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def isp(db_path: Path, event_bus, policy_store) -> Generator:
    """ISP engine."""
    from udl.subsystems.isp.engine import IdentitySessionProtection

    engine = IdentitySessionProtection(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def asm(db_path: Path, event_bus, policy_store) -> Generator:
    """ASM engine."""
    from udl.subsystems.asm.engine import AttackSurfaceManagement

    engine = AttackSurfaceManagement(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def atae(db_path: Path, event_bus, policy_store) -> Generator:
    """ATAE engine."""
    from udl.subsystems.atae.engine import AIThreatAnalysisEngine

    engine = AIThreatAnalysisEngine(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def tce(db_path: Path, event_bus, policy_store) -> Generator:
    """TCE engine."""
    from udl.subsystems.tce.engine import ThreatContainmentEngine

    engine = ThreatContainmentEngine(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
    )
    yield engine
    engine.close()


@pytest.fixture
def drr(db_path: Path, event_bus, policy_store, tmp_path: Path) -> Generator:
    """DRR engine with isolated backup directory."""
    from udl.subsystems.drr.engine import DataRecoveryResilience

    engine = DataRecoveryResilience(
        db_path=db_path, event_bus=event_bus, policy_store=policy_store,
        backup_dir=tmp_path / "backups",
    )
    yield engine
    engine.close()


@pytest.fixture
def usr(event_bus, policy_store, udl_store) -> Generator:
    """USR engine."""
    from udl.subsystems.usr.engine import UnifiedSecurityResponse

    engine = UnifiedSecurityResponse(
        event_bus=event_bus, policy_store=policy_store, udl_store=udl_store,
    )
    yield engine
    engine.stop()


@pytest.fixture
def udl_core(db_path: Path) -> Generator:
    """Full UDLCore instance with isolated database.
    
    NOTE: start() is NOT called here — it launches background psutil threads
    that cause access violations on Windows under pytest's own process
    inspection. Call start() explicitly only in tests that need it, and
    only in subprocess-isolated tests.
    """
    from udl.udl_core import UDLCore

    core = UDLCore(db_path=db_path)
    yield core
    # stop() is safe without start()
    core.stop()
