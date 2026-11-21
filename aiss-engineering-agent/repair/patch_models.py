"""Module 5 — Patch Generator data models."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PatchStatus(str, Enum):
    DRAFT = "draft"
    VALIDATED = "validated"
    REJECTED = "rejected"
    APPLIED = "applied"
    ROLLED_BACK = "rolled_back"


class PatchType(str, Enum):
    UNIFIED_DIFF = "unified_diff"
    FULL_REPLACEMENT = "full_replacement"
    AST_EDIT = "ast_edit"
    LINE_EDIT = "line_edit"


class FilePatch(BaseModel):
    """A patch for a single file."""
    file_path: str
    original_hash: str = ""   # SHA-256 of file before patch
    patched_hash: str = ""    # SHA-256 after patch (set after generation)
    patch_type: PatchType = PatchType.UNIFIED_DIFF
    unified_diff: str = ""
    original_content: str = ""
    patched_content: str = ""
    description: str = ""
    lines_added: int = 0
    lines_removed: int = 0


class GeneratedPatch(BaseModel):
    """A complete patch set for a repair plan."""
    patch_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    plan_id: str = ""
    incident_id: str = ""
    root_cause_id: str = ""
    strategy_id: str = ""

    file_patches: list[FilePatch] = Field(default_factory=list)

    status: PatchStatus = PatchStatus.DRAFT
    generator_version: str = "5.0.0"

    original_file_hashes: dict[str, str] = Field(default_factory=dict)  # path → sha256
    patch_hash: str = ""   # hash of the entire patch set

    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    validation_errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def compute_patch_hash(self) -> str:
        raw = "|".join(f"{fp.file_path}:{fp.unified_diff}" for fp in self.file_patches)
        h = hashlib.sha256(raw.encode()).hexdigest()[:24]
        self.patch_hash = h
        return h
