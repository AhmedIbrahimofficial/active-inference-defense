"""Tests for UDLCore lifecycle management.

Background-thread tests (start/stop) are marked 'subprocess' and skipped
in the default run because psutil.process_iter() causes Windows access
violations when running under pytest's own process inspection.

All structural and logic tests (construction, emergency stop, status when
not started, ZTAC injection) run in-process safely.
"""

from __future__ import annotations

import sys

import pytest


class TestUdlCoreConstruction:
    """Tests for UDLCore initialization — no threads started."""

    def test_constructs_all_subsystems(self, udl_core):
        """All 10 subsystems must be instantiated."""
        assert udl_core.ztac is not None
        assert udl_core.etd is not None
        assert udl_core.dppg is not None
        assert udl_core.ndi is not None
        assert udl_core.isp is not None
        assert udl_core.asm is not None
        assert udl_core.atae is not None
        assert udl_core.tce is not None
        assert udl_core.drr is not None
        assert udl_core.usr is not None

    def test_shared_infrastructure_created(self, udl_core):
        """Shared infrastructure must be created."""
        assert udl_core.event_bus is not None
        assert udl_core.policy_store is not None
        assert udl_core.udl_store is not None

    def test_started_flag_false_before_start(self, udl_core):
        assert udl_core._started is False


class TestUdlCoreZtacInjection:
    """Verify that UDLCore passes udl_store to ZTAC (Finding 1 fix)."""

    def test_ztac_has_udl_store(self, udl_core):
        """ZTAC must have the shared udl_store injected."""
        assert udl_core.ztac._udl_store is not None
        assert udl_core.ztac._udl_store is udl_core.udl_store

    def test_ztac_udl_store_is_same_instance_as_core(self, udl_core):
        """UDLCore.udl_store and ztac._udl_store must be the same object."""
        assert udl_core.ztac._udl_store is udl_core.udl_store


class TestUdlCoreEmergencyStop:
    """Tests for emergency stop — no background threads needed."""

    def test_emergency_stop_activates(self, udl_core):
        udl_core.emergency_stop()
        assert udl_core.udl_store.is_emergency_stop_active() is True
        for sub in ("ztac", "etd", "dppg", "ndi", "isp", "asm", "atae", "tce", "drr", "usr"):
            assert udl_core.policy_store.get_permission_level(sub) == "read_only"

    def test_clear_emergency_stop_restores_defaults(self, udl_core):
        udl_core.emergency_stop()
        udl_core.clear_emergency_stop()

        assert udl_core.udl_store.is_emergency_stop_active() is False
        assert udl_core.policy_store.get_permission_level("ztac") == "controlled_auto"
        assert udl_core.policy_store.get_permission_level("tce") == "restricted"
        assert udl_core.policy_store.get_permission_level("asm") == "read_only"


class TestUdlCoreStatus:
    """Tests for status reporting — no background threads needed."""

    def test_status_returns_expected_keys(self, udl_core):
        status = udl_core.status()
        assert "started" in status
        assert "emergency_stop" in status
        assert "security_state" in status
        assert "module_health" in status
        assert "event_count" in status
        assert "sse_integration" in status

    def test_status_not_started(self, udl_core):
        assert udl_core.status()["started"] is False

    def test_sse_integration_down_before_start(self, udl_core):
        """SSE integration must be 'down' when USR hasn't been activated."""
        assert udl_core.status()["sse_integration"] == "down"

    def test_stop_without_start_does_not_error(self, udl_core):
        """Stopping without starting should not raise."""
        udl_core.stop()
        assert udl_core._started is False


class TestUdlCoreDrrDoubleCloseFix:
    """Verify the DRR double-close fix in UDLCore.stop().

    Before the fix, stop() called drr.close() both inside the loop (via
    drr.stop()) and again in the cleanup block. The cleanup block now only
    closes ztac, tce, and the shared infrastructure — not drr again.
    """

    def test_drr_not_in_cleanup_close_calls(self):
        """The fix removes the duplicate drr.close() from the cleanup block.

        Verified by inspecting the source of UDLCore.stop().
        """
        import inspect
        from udl.udl_core import UDLCore
        source = inspect.getsource(UDLCore.stop)

        # Count how many times drr.close() appears in the stop method
        drr_close_count = source.count("self.drr.close()")
        assert drr_close_count == 0, (
            f"self.drr.close() should not appear in stop() — DRR is "
            f"closed by drr.stop() in the loop. Found {drr_close_count} occurrence(s)."
        )
