"""UDL Subsystem Lifecycle Model.

Defines a formal lifecycle state machine for all UDL subsystems:

    UNINITIALIZED → INITIALIZING → READY → RUNNING → DEGRADED → FAILED
                                        ↘               ↗
                                      SHUTTING_DOWN → STOPPED

Rules:
- Invalid transitions are blocked (raises LifecycleError).
- Partial init failure transitions to FAILED, not silently to READY.
- A FAILED or STOPPED subsystem cannot restart without an explicit reset.
- DEGRADED is for runtime partial failures (e.g. sensor errors > threshold)
  while still operational. FAILED means the subsystem cannot process events.
- Transitions are logged at INFO level with timestamps.
- Thread-safe via RLock.
"""

from __future__ import annotations

import logging
import threading
from datetime import UTC, datetime
from enum import Enum
from typing import Callable

logger = logging.getLogger(__name__)


class SubsystemState(str, Enum):
    UNINITIALIZED = "uninitialized"
    INITIALIZING = "initializing"
    READY = "ready"
    RUNNING = "running"
    DEGRADED = "degraded"
    FAILED = "failed"
    SHUTTING_DOWN = "shutting_down"
    STOPPED = "stopped"


# Valid transitions: from → {allowed to states}
_VALID_TRANSITIONS: dict[SubsystemState, frozenset[SubsystemState]] = {
    SubsystemState.UNINITIALIZED: frozenset({SubsystemState.INITIALIZING}),
    SubsystemState.INITIALIZING: frozenset({SubsystemState.READY, SubsystemState.FAILED}),
    SubsystemState.READY: frozenset({SubsystemState.RUNNING, SubsystemState.FAILED, SubsystemState.SHUTTING_DOWN}),
    SubsystemState.RUNNING: frozenset({SubsystemState.DEGRADED, SubsystemState.FAILED, SubsystemState.SHUTTING_DOWN}),
    SubsystemState.DEGRADED: frozenset({SubsystemState.RUNNING, SubsystemState.FAILED, SubsystemState.SHUTTING_DOWN}),
    SubsystemState.FAILED: frozenset({SubsystemState.UNINITIALIZED}),  # requires explicit reset
    SubsystemState.SHUTTING_DOWN: frozenset({SubsystemState.STOPPED}),
    SubsystemState.STOPPED: frozenset({SubsystemState.UNINITIALIZED}),  # requires explicit reset
}

# States considered "healthy" for USR health reporting
HEALTHY_STATES = frozenset({SubsystemState.READY, SubsystemState.RUNNING})
# States that indicate the subsystem is processing events
ACTIVE_STATES = frozenset({SubsystemState.RUNNING, SubsystemState.DEGRADED})


class LifecycleError(RuntimeError):
    """Raised when an invalid lifecycle transition is attempted."""


class SubsystemLifecycle:
    """Thread-safe lifecycle state machine for a single UDL subsystem.

    Usage:
        lc = SubsystemLifecycle("ztac")
        lc.transition(SubsystemState.INITIALIZING)
        try:
            # ... do init work ...
            lc.transition(SubsystemState.READY)
        except Exception as e:
            lc.transition(SubsystemState.FAILED, reason=str(e))

    Observers can subscribe to state changes:
        lc.on_state_change(callback)  # callback(old, new, subsystem_name)
    """

    def __init__(self, subsystem_name: str) -> None:
        self._name = subsystem_name
        self._state = SubsystemState.UNINITIALIZED
        self._lock = threading.RLock()
        self._state_history: list[dict] = []
        self._observers: list[Callable] = []
        self._failure_reason: str = ""

    @property
    def state(self) -> SubsystemState:
        with self._lock:
            return self._state

    @property
    def failure_reason(self) -> str:
        with self._lock:
            return self._failure_reason

    def is_healthy(self) -> bool:
        return self._state in HEALTHY_STATES

    def is_active(self) -> bool:
        return self._state in ACTIVE_STATES

    def transition(self, new_state: SubsystemState, reason: str = "") -> None:
        """Attempt a lifecycle transition. Raises LifecycleError if invalid."""
        with self._lock:
            old_state = self._state
            allowed = _VALID_TRANSITIONS.get(old_state, frozenset())
            if new_state not in allowed:
                raise LifecycleError(
                    f"{self._name}: invalid transition {old_state.value} → {new_state.value}. "
                    f"Allowed: {[s.value for s in allowed]}"
                )
            self._state = new_state
            if new_state == SubsystemState.FAILED:
                self._failure_reason = reason
            ts = datetime.now(UTC).isoformat()
            entry = {"from": old_state.value, "to": new_state.value,
                     "at": ts, "reason": reason}
            self._state_history.append(entry)
            # Keep history bounded
            if len(self._state_history) > 100:
                self._state_history = self._state_history[-50:]

        level = logging.WARNING if new_state in (SubsystemState.FAILED, SubsystemState.DEGRADED) else logging.INFO
        logger.log(
            level,
            "Lifecycle[%s]: %s → %s%s",
            self._name, old_state.value, new_state.value,
            f" ({reason})" if reason else "",
        )

        # Notify observers (outside lock to avoid deadlock)
        for observer in list(self._observers):
            try:
                observer(old_state, new_state, self._name)
            except Exception as exc:
                logger.error("Lifecycle[%s]: observer error: %s", self._name, exc)

    def reset(self) -> None:
        """Reset from FAILED or STOPPED back to UNINITIALIZED for restart."""
        with self._lock:
            if self._state not in (SubsystemState.FAILED, SubsystemState.STOPPED):
                raise LifecycleError(
                    f"{self._name}: can only reset from FAILED or STOPPED, "
                    f"current state is {self._state.value}"
                )
            self._failure_reason = ""
            self._state = SubsystemState.UNINITIALIZED
            self._state_history.append({
                "from": self._state.value, "to": SubsystemState.UNINITIALIZED.value,
                "at": datetime.now(UTC).isoformat(), "reason": "reset",
            })
        logger.info("Lifecycle[%s]: reset to UNINITIALIZED", self._name)

    def on_state_change(self, callback: Callable) -> Callable:
        """Register a state-change observer. Returns an unregister function."""
        self._observers.append(callback)
        def _unregister():
            try:
                self._observers.remove(callback)
            except ValueError:
                pass
        return _unregister

    def get_history(self) -> list[dict]:
        with self._lock:
            return list(self._state_history)

    def status_dict(self) -> dict:
        with self._lock:
            return {
                "subsystem": self._name,
                "state": self._state.value,
                "healthy": self._state in HEALTHY_STATES,
                "active": self._state in ACTIVE_STATES,
                "failure_reason": self._failure_reason,
                "history_len": len(self._state_history),
            }
