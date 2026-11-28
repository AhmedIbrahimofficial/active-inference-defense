"""Phase 3 — Lifecycle and fault-resilience tests.

Tests the SubsystemLifecycle state machine, UDLCore partial-init behaviour,
double-start idempotency, and stop-without-start safety.

None of these tests launch real psutil background threads — lifecycle
transitions are verified in-process without spawning system monitors.
"""

from __future__ import annotations

import pytest

from udl.lifecycle import (
    LifecycleError,
    SubsystemLifecycle,
    SubsystemState,
)


# ── SubsystemLifecycle state machine ─────────────────────────────────────────

class TestLifecycleTransitions:
    """State-machine transitions."""

    def test_initial_state_is_uninitialized(self):
        lc = SubsystemLifecycle("test")
        assert lc.state == SubsystemState.UNINITIALIZED

    def test_valid_happy_path(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        lc.transition(SubsystemState.RUNNING)
        assert lc.state == SubsystemState.RUNNING

    def test_running_to_degraded(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        lc.transition(SubsystemState.RUNNING)
        lc.transition(SubsystemState.DEGRADED)
        assert lc.state == SubsystemState.DEGRADED

    def test_degraded_recovers_to_running(self):
        lc = SubsystemLifecycle("test")
        for s in [SubsystemState.INITIALIZING, SubsystemState.READY,
                  SubsystemState.RUNNING, SubsystemState.DEGRADED]:
            lc.transition(s)
        lc.transition(SubsystemState.RUNNING)
        assert lc.state == SubsystemState.RUNNING

    def test_shutdown_sequence(self):
        lc = SubsystemLifecycle("test")
        for s in [SubsystemState.INITIALIZING, SubsystemState.READY,
                  SubsystemState.RUNNING, SubsystemState.SHUTTING_DOWN]:
            lc.transition(s)
        lc.transition(SubsystemState.STOPPED)
        assert lc.state == SubsystemState.STOPPED

    def test_init_failure_to_failed(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.FAILED, reason="DB unavailable")
        assert lc.state == SubsystemState.FAILED
        assert "DB unavailable" in lc.failure_reason

    def test_invalid_transition_raises(self):
        lc = SubsystemLifecycle("test")
        with pytest.raises(LifecycleError):
            lc.transition(SubsystemState.RUNNING)  # skip INITIALIZING/READY

    def test_uninitialized_cannot_go_to_stopped_directly(self):
        lc = SubsystemLifecycle("test")
        with pytest.raises(LifecycleError):
            lc.transition(SubsystemState.STOPPED)

    def test_failed_cannot_restart_without_reset(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.FAILED)
        with pytest.raises(LifecycleError):
            lc.transition(SubsystemState.INITIALIZING)

    def test_reset_from_failed_allows_restart(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.FAILED)
        lc.reset()
        assert lc.state == SubsystemState.UNINITIALIZED
        # Can now start again
        lc.transition(SubsystemState.INITIALIZING)
        assert lc.state == SubsystemState.INITIALIZING

    def test_reset_from_stopped_allows_restart(self):
        lc = SubsystemLifecycle("test")
        for s in [SubsystemState.INITIALIZING, SubsystemState.READY,
                  SubsystemState.RUNNING, SubsystemState.SHUTTING_DOWN,
                  SubsystemState.STOPPED]:
            lc.transition(s)
        lc.reset()
        assert lc.state == SubsystemState.UNINITIALIZED

    def test_reset_from_running_raises(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        lc.transition(SubsystemState.RUNNING)
        with pytest.raises(LifecycleError):
            lc.reset()

    def test_history_records_every_transition(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        history = lc.get_history()
        assert len(history) == 2
        assert history[0]["from"] == "uninitialized"
        assert history[0]["to"] == "initializing"
        assert history[1]["from"] == "initializing"
        assert history[1]["to"] == "ready"


class TestLifecycleHelpers:
    """is_healthy / is_active / status_dict."""

    def test_ready_is_healthy(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        assert lc.is_healthy() is True

    def test_running_is_healthy(self):
        lc = SubsystemLifecycle("test")
        for s in [SubsystemState.INITIALIZING, SubsystemState.READY, SubsystemState.RUNNING]:
            lc.transition(s)
        assert lc.is_healthy() is True

    def test_degraded_is_not_healthy_but_active(self):
        lc = SubsystemLifecycle("test")
        for s in [SubsystemState.INITIALIZING, SubsystemState.READY,
                  SubsystemState.RUNNING, SubsystemState.DEGRADED]:
            lc.transition(s)
        assert lc.is_healthy() is False
        assert lc.is_active() is True

    def test_failed_is_neither_healthy_nor_active(self):
        lc = SubsystemLifecycle("test")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.FAILED)
        assert lc.is_healthy() is False
        assert lc.is_active() is False

    def test_status_dict_shape(self):
        lc = SubsystemLifecycle("ztac")
        lc.transition(SubsystemState.INITIALIZING)
        lc.transition(SubsystemState.READY)
        d = lc.status_dict()
        assert d["subsystem"] == "ztac"
        assert d["state"] == "ready"
        assert d["healthy"] is True


class TestLifecycleObservers:
    """State-change observer mechanism."""

    def test_observer_called_on_transition(self):
        calls = []
        lc = SubsystemLifecycle("test")
        lc.on_state_change(lambda old, new, name: calls.append((old, new)))
        lc.transition(SubsystemState.INITIALIZING)
        assert len(calls) == 1
        assert calls[0] == (SubsystemState.UNINITIALIZED, SubsystemState.INITIALIZING)

    def test_unregister_stops_callbacks(self):
        calls = []
        lc = SubsystemLifecycle("test")
        unregister = lc.on_state_change(lambda o, n, name: calls.append(n))
        lc.transition(SubsystemState.INITIALIZING)
        unregister()
        lc.transition(SubsystemState.READY)
        assert len(calls) == 1  # only the first transition

    def test_bad_observer_does_not_block_transition(self):
        lc = SubsystemLifecycle("test")
        lc.on_state_change(lambda o, n, name: (_ for _ in ()).throw(RuntimeError("bad")))
        # Should not raise
        lc.transition(SubsystemState.INITIALIZING)
        assert lc.state == SubsystemState.INITIALIZING


# ── UDLCore lifecycle integration ─────────────────────────────────────────────

class TestUDLCoreLifecycleIntegration:
    """UDLCore lifecycle without psutil background threads (Windows safe)."""

    def test_udl_core_stop_without_start_is_safe(self, udl_core):
        """stop() without start() must not raise (already tested but re-verify here)."""
        udl_core.stop()  # should not raise
        assert udl_core._started is False

    def test_udl_core_double_stop_is_safe(self, udl_core):
        udl_core.stop()
        udl_core.stop()  # second stop — no error

    def test_udl_core_emergency_stop_before_start(self, udl_core):
        """Emergency stop can be activated even if UDL hasn't been started."""
        udl_core.emergency_stop()
        assert udl_core.udl_store.is_emergency_stop_active() is True

    def test_udl_core_clear_emergency_stop_restores_tce_to_restricted(self, udl_core):
        udl_core.emergency_stop()
        udl_core.clear_emergency_stop()
        level = udl_core.policy_store.get_permission_level("tce")
        assert level == "restricted"

    def test_udl_core_status_includes_expected_keys(self, udl_core):
        status = udl_core.status()
        for key in ("started", "emergency_stop", "security_state", "module_health",
                    "event_count", "sse_integration"):
            assert key in status

    def test_partial_init_does_not_produce_healthy_state(self, db_path):
        """A UDLCore that was constructed but not started should not report 'secure'."""
        from udl.udl_core import UDLCore
        core = UDLCore(db_path=db_path)
        # Don't call start() — no subsystems have reported
        status = core.status()
        # Security state will be None (nothing saved yet) OR posture won't be "secure"
        state = status.get("security_state")
        if state:
            assert state.get("posture") != "secure", (
                "A system where no subsystems have reported must not claim 'secure'"
            )
        core.stop()
