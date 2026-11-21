"""Module 7 — Rollback & Recovery Engine models."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RollbackStatus(str, Enum):
    NOT_NEEDED = "not_needed"
    SNAPSHOT_TAKEN = "snapshot_taken"
    APPLIED = "applied"
    ROLLING_BACK = "rolling_back"
    ROLLED_BACK = "rolled_back"
    RECOVERY_FAILED = "recovery_failed"
    VERIFIED = "verified"


class FileSnapshot(BaseModel):
    """Snapshot of a single file before a repair."""
    file_path: str
    sha256: str = ""
    content: str = ""
    size_bytes: int = 0
    exists: bool = True


class RepairSnapshot(BaseModel):
    """Pre-repair snapshot of all files that will be modified."""
    snapshot_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repair_id: str = ""
    plan_id: str = ""
    patch_id: str = ""

    file_snapshots: list[FileSnapshot] = Field(default_factory=list)
    git_state: str = ""       # current HEAD commit hash
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    status: RollbackStatus = RollbackStatus.SNAPSHOT_TAKEN
    rollback_reason: str = ""
    rollback_at: datetime | None = None
    verification_passed: bool = False
    verification_details: str = ""


class RollbackResult(BaseModel):
    """Result of a rollback operation."""
    repair_id: str
    snapshot_id: str
    success: bool
    restored_files: list[str] = Field(default_factory=list)
    failed_files: list[str] = Field(default_factory=list)
    error: str = ""
    verified: bool = False
    rolled_back_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
