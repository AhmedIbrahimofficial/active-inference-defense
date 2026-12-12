"""UDL Core — creates and wires all 10 subsystems together.

This is the single entry point for the Universal Defense Layer.
Calling UDLCore.start() initialises every subsystem and the shared
infrastructure (Event Bus, Policy Store, UDL Store).

Usage (from aiss-engineering-agent main.py):
    from udl.udl_core import UDLCore
    udl = UDLCore()
    udl.start()
    # udl.stop() on shutdown
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class UDLCore:
    """Creates, wires, and manages all 10 UDL subsystems.

    Thread-safe. All subsystems share the same SQLite database (WAL mode)
    and Event Bus instance.
    """

    def __init__(self, db_path: Path | None = None, watched_dirs: list[str] | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._watched_dirs = watched_dirs or []
        self._started = False

        # Shared infrastructure
        from udl.events.bus import EventBus
        from udl.policy.store import PolicyStore
        from udl.store import UDLStore

        self.event_bus = EventBus(db_path=self._db_path)
        self.policy_store = PolicyStore(db_path=self._db_path, event_bus=self.event_bus)
        self.udl_store = UDLStore(db_path=self._db_path)

        # Subsystem 1 — ZTAC
        from udl.subsystems.ztac.engine import ZeroTrustAccessControl
        self.ztac = ZeroTrustAccessControl(
            db_path=self._db_path, event_bus=self.event_bus,
            policy_store=self.policy_store, udl_store=self.udl_store,
        )

        # Subsystem 2 — ETD
        from udl.subsystems.etd.engine import EndpointThreatDefense
        self.etd = EndpointThreatDefense(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 3 — DPPG
        from udl.subsystems.dppg.engine import DataProtectionPrivacyGuard
        self.dppg = DataProtectionPrivacyGuard(
            db_path=self._db_path, event_bus=self.event_bus,
            policy_store=self.policy_store, watched_dirs=self._watched_dirs,
        )

        # Subsystem 4 — NDI
        from udl.subsystems.ndi.engine import NetworkDefenseIntelligence
        self.ndi = NetworkDefenseIntelligence(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 5 — ISP
        from udl.subsystems.isp.engine import IdentitySessionProtection
        self.isp = IdentitySessionProtection(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 6 — ASM
        from udl.subsystems.asm.engine import AttackSurfaceManagement
        self.asm = AttackSurfaceManagement(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 7 — ATAE
        from udl.subsystems.atae.engine import AIThreatAnalysisEngine
        self.atae = AIThreatAnalysisEngine(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 8 — TCE
        from udl.subsystems.tce.engine import ThreatContainmentEngine
        self.tce = ThreatContainmentEngine(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 9 — DRR
        from udl.subsystems.drr.engine import DataRecoveryResilience
        self.drr = DataRecoveryResilience(
            db_path=self._db_path, event_bus=self.event_bus, policy_store=self.policy_store
        )

        # Subsystem 10 — USR (coordinator — started last)
        from udl.subsystems.usr.engine import UnifiedSecurityResponse
        self.usr = UnifiedSecurityResponse(
            event_bus=self.event_bus,
            policy_store=self.policy_store,
            udl_store=self.udl_store,
        )

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        """Start all 10 subsystems in dependency order."""
        if self._started:
            return

        logger.info("UDL: starting all 10 subsystems…")

        # Infrastructure is already initialised in __init__.
        # Start monitoring/background threads for each subsystem.
        try:
            self.etd.start()
            logger.info("UDL: ETD started")
        except Exception as exc:
            logger.error("UDL: ETD start failed: %s", exc)

        try:
            self.ndi.start()
            logger.info("UDL: NDI started")
        except Exception as exc:
            logger.error("UDL: NDI start failed: %s", exc)

        try:
            self.isp.start()
            logger.info("UDL: ISP started")
        except Exception as exc:
            logger.error("UDL: ISP start failed: %s", exc)

        if self._watched_dirs:
            try:
                self.dppg.start()
                logger.info("UDL: DPPG started (%d watched dirs)", len(self._watched_dirs))
            except Exception as exc:
                logger.error("UDL: DPPG start failed: %s", exc)

        try:
            self.asm.start()
            if self.asm.wait_until_ready(timeout=90):
                logger.info("UDL: ASM started")
            else:
                logger.error("UDL: ASM degraded: %s", self.asm.worker_error or "worker readiness timeout")
        except Exception as exc:
            logger.error("UDL: ASM start failed: %s", exc)

        try:
            self.drr.start()
            logger.info("UDL: DRR started")
        except Exception as exc:
            logger.error("UDL: DRR start failed: %s", exc)

        try:
            self.atae.start()
            logger.info("UDL: ATAE started")
        except Exception as exc:
            logger.error("UDL: ATAE start failed: %s", exc)

        # USR last — it subscribes to everyone else
        try:
            self.usr.start()
            self.usr.update_security_state()
            logger.info("UDL: USR started — all subsystems online")
        except Exception as exc:
            logger.error("UDL: USR start failed: %s", exc)

        self._started = True
        logger.info("UDL: all subsystems started")

    def stop(self) -> None:
        """Stop all subsystems gracefully."""
        logger.info("UDL: stopping all subsystems…")

        for name, subsystem in [
            ("USR", self.usr), ("ATAE", self.atae), ("DRR", self.drr),
            ("ASM", self.asm), ("DPPG", self.dppg), ("ISP", self.isp),
            ("NDI", self.ndi), ("ETD", self.etd),
        ]:
            try:
                subsystem.stop()
                logger.info("UDL: %s stopped", name)
            except Exception as exc:
                logger.error("UDL: %s stop failed: %s", name, exc)

        try:
            self.event_bus.close()
            self.policy_store.close()
            self.udl_store.close()
            self.ztac.close()
            self.tce.close()
        except Exception as exc:
            logger.error("UDL: cleanup error: %s", exc)

        self._started = False
        logger.info("UDL: all subsystems stopped")

    # ── Emergency stop ────────────────────────────────────────────────

    def emergency_stop(self) -> None:
        """Activate emergency stop: halt all automated actions, READ_ONLY."""
        logger.critical("UDL: EMERGENCY STOP ACTIVATED")
        self.udl_store.set_emergency_stop(True)
        self.policy_store.set_all_permissions("read_only")
        self.usr.update_security_state()

    def clear_emergency_stop(self) -> None:
        """Deactivate emergency stop and restore default permissions."""
        logger.info("UDL: emergency stop cleared")
        self.udl_store.set_emergency_stop(False)
        # Restore defaults
        defaults = {
            "ztac": "controlled_auto", "etd": "assisted", "dppg": "assisted",
            "ndi": "assisted", "isp": "assisted", "asm": "read_only",
            "atae": "read_only", "tce": "restricted", "drr": "assisted", "usr": "assisted",
        }
        for sub, level in defaults.items():
            self.policy_store.set_permission_level(sub, level)

    # ── Status ────────────────────────────────────────────────────────

    def status(self) -> dict[str, Any]:
        """Return a summary of UDL state for the FastAPI health endpoint."""
        return {
            "started": self._started,
            "emergency_stop": self.udl_store.is_emergency_stop_active(),
            "security_state": self.udl_store.get_latest_security_state(),
            "module_health": self.udl_store.get_module_health(),
            "event_count": self.event_bus.get_event_count(),
            "sse_integration": self.usr.get_sse_integration_status(),
        }
