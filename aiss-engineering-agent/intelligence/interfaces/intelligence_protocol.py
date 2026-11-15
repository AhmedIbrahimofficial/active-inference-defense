"""Intelligence protocol — defines the public contract of IntelligenceCore.

Any object conforming to this protocol can replace IntelligenceCore in
tests or alternative implementations without changing callers.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class IntelligenceCoreProtocol(Protocol):
    """Structural protocol for the intelligence core."""

    @property
    def is_ready(self) -> bool:
        """True if the core is initialized and ready to process requests."""
        ...

    def initialize(self) -> None:
        """Initialize all subsystems."""
        ...

    def shutdown(self) -> None:
        """Shut down all subsystems cleanly."""
        ...

    def analyze(self, raw_context: dict[str, Any]) -> dict[str, Any]:
        """Analyze engineering context and return a structured result."""
        ...

    def get_status(self) -> dict[str, Any]:
        """Return a summary of the core's current state."""
        ...
