"""Rollback manager (Phase B stub).

In Phase A this module is a placeholder. The actual implementation will
use Git worktrees to manage repair operations and rollback failed repairs.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RollbackState:
    """State of a rollback operation."""

    commit_hash: str
    worktree_path: str
    is_active: bool


class RollbackManager:
    """Manages rollback for failed repairs.

    Phase B: Will use isolated Git worktrees for repair operations and
    automatically rollback on failure.
    """

    def __init__(self) -> None:
        pass

    def create_worktree(self, branch_name: str) -> str | None:
        """Create an isolated Git worktree for a repair.

        Phase A: Returns None.
        """
        return None

    def rollback(self, worktree_path: str) -> bool:
        """Rollback a repair operation.

        Phase A: Returns False.
        """
        return False
