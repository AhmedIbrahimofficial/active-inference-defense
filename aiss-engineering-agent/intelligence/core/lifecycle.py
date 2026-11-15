"""Lifecycle manager for the intelligence subsystem.

Tracks whether IntelligenceCore has been initialized and manages
clean shutdown.
"""

from __future__ import annotations

import logging
from enum import Enum
from typing import Callable

logger = logging.getLogger(__name__)


class LifecycleState(str, Enum):
    UNINITIALIZED = "uninitialized"
    INITIALIZING = "initializing"
    READY = "ready"
    SHUTTING_DOWN = "shutting_down"
    SHUT_DOWN = "shut_down"
    ERROR = "error"


class Lifecycle:
    """Simple lifecycle state machine for the intelligence core."""

    _VALID_TRANSITIONS: dict[LifecycleState, set[LifecycleState]] = {
        LifecycleState.UNINITIALIZED: {LifecycleState.INITIALIZING},
        LifecycleState.INITIALIZING: {LifecycleState.READY, LifecycleState.ERROR},
        LifecycleState.READY: {LifecycleState.SHUTTING_DOWN, LifecycleState.ERROR},
        LifecycleState.SHUTTING_DOWN: {LifecycleState.SHUT_DOWN, LifecycleState.ERROR},
        LifecycleState.SHUT_DOWN: set(),
        LifecycleState.ERROR: {LifecycleState.UNINITIALIZED},
    }

    def __init__(self) -> None:
        self._state: LifecycleState = LifecycleState.UNINITIALIZED
        self._shutdown_hooks: list[Callable[[], None]] = []

    @property
    def state(self) -> LifecycleState:
        return self._state

    @property
    def is_ready(self) -> bool:
        return self._state == LifecycleState.READY

    def transition(self, new_state: LifecycleState) -> None:
        """Transition to a new state, raising ValueError on invalid transition."""
        allowed = self._VALID_TRANSITIONS.get(self._state, set())
        if new_state not in allowed:
            raise ValueError(
                f"Invalid lifecycle transition: {self._state.value} → {new_state.value}. "
                f"Allowed: {[s.value for s in allowed]}"
            )
        logger.debug("Lifecycle: %s → %s", self._state.value, new_state.value)
        self._state = new_state

    def register_shutdown_hook(self, hook: Callable[[], None]) -> None:
        """Register a callable to run during shutdown."""
        self._shutdown_hooks.append(hook)

    def shutdown(self) -> None:
        """Execute all shutdown hooks and transition to SHUT_DOWN."""
        if self._state not in (LifecycleState.READY, LifecycleState.ERROR):
            return
        try:
            self.transition(LifecycleState.SHUTTING_DOWN)
        except ValueError:
            # Already shutting down or shut down
            return

        for hook in self._shutdown_hooks:
            try:
                hook()
            except Exception as exc:
                logger.warning("Shutdown hook error: %s", exc)

        try:
            self.transition(LifecycleState.SHUT_DOWN)
        except ValueError:
            pass

    def reset_after_error(self) -> None:
        """Reset to UNINITIALIZED so the core can be re-initialized."""
        if self._state == LifecycleState.ERROR:
            self._state = LifecycleState.UNINITIALIZED
