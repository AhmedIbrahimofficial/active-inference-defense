"""Repair policy (Phase B stub).

In Phase A this module is a placeholder. The actual implementation will
define policies for when and how repairs are applied.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RepairAction(str, Enum):
    """Actions that can be taken for a repair."""

    SKIP = "skip"
    NOTIFY = "notify"
    ATTEMPT = "attempt"
    REQUIRE_APPROVAL = "require_approval"


@dataclass
class PolicyDecision:
    """A policy decision for a potential repair."""

    action: RepairAction
    reason: str
    risk_score: float


class RepairPolicy:
    """Evaluates repair plans against policies.

    Phase B: Will define rules for when repairs are attempted, when they
    require approval, and when they are skipped.
    """

    def __init__(self) -> None:
        pass

    def evaluate(self, repair_plan: dict) -> PolicyDecision:
        """Evaluate a repair plan against policies.

        Phase A: Returns a SKIP decision.
        """
        return PolicyDecision(
            action=RepairAction.SKIP,
            reason="Repair policies not implemented in Phase A",
            risk_score=1.0,
        )
