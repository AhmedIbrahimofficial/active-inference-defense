"""Module 7 — Rollback & Recovery Engine.

Snapshots are mandatory before mutation. Recovery restores only the files
captured by that snapshot and verifies the resulting bytes from disk.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from repair.file_safety import apply_transaction, canonical_target, hash_bytes
from repair.rollback_models import (
    FileSnapshot,
    RepairSnapshot,
    RollbackResult,
    RollbackStatus,
)

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS repair_snapshots (
    snapshot_id  TEXT PRIMARY KEY,
    repair_id    TEXT NOT NULL DEFAULT '',
    plan_id      TEXT NOT NULL DEFAULT '',
    patch_id     TEXT NOT NULL DEFAULT '',
    git_state    TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'snapshot_taken',
    created_at   TEXT NOT NULL,
    rollback_at  TEXT,
    rollback_reason TEXT NOT NULL DEFAULT '',
    verification_passed INTEGER NOT NULL DEFAULT 0,
    verification_details TEXT NOT NULL DEFAULT '',
    file_snapshots TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_rs_repair ON repair_snapshots(repair_id);
CREATE INDEX IF NOT EXISTS idx_rs_status ON repair_snapshots(status);
"""


class RollbackEngine:
    """Creates durable pre-repair snapshots and verifies file recovery."""

    def __init__(
        self,
        db_path: Path | None = None,
        project_root: Path | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._project_root = project_root or cfg.project_root
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
        return self._conn

    def _init_db(self) -> None:
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def create_snapshot(self, patch: Any, plan: Any = None) -> RepairSnapshot:
        """Capture and persist every target before any repair write occurs."""
        file_patches = list(getattr(patch, "file_patches", []))
        if not file_patches:
            raise ValueError("Cannot snapshot an empty patch")

        snapshot = RepairSnapshot(
            repair_id=getattr(patch, "patch_id", ""),
            plan_id=getattr(patch, "plan_id", "") if hasattr(patch, "plan_id") else "",
            patch_id=getattr(patch, "patch_id", ""),
        )
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                cwd=str(self._project_root),
            )
            if proc.returncode == 0:
                snapshot.git_state = proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            snapshot.git_state = ""

        seen: set[Path] = set()
        for fp in file_patches:
            target = canonical_target(self._project_root, fp.file_path)
            if target in seen:
                raise ValueError(f"Duplicate snapshot target: {target}")
            seen.add(target)
            if not target.exists():
                if fp.original_hash:
                    raise ValueError(f"Snapshot target disappeared: {target}")
                snapshot.file_snapshots.append(FileSnapshot(file_path=str(target), exists=False))
                continue
            if not target.is_file():
                raise ValueError(f"Snapshot target is not a regular file: {target}")
            data = target.read_bytes()
            digest = hash_bytes(data)
            if not fp.original_hash or digest != fp.original_hash:
                raise ValueError(f"Snapshot hash mismatch: {target}")
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"Snapshot target is not UTF-8: {target}") from exc
            snapshot.file_snapshots.append(FileSnapshot(
                file_path=str(target),
                sha256=digest,
                content=content,
                size_bytes=len(data),
                exists=True,
            ))

        self._persist_snapshot(snapshot)
        persisted = self.get_snapshot(snapshot.snapshot_id)
        if persisted is None or persisted.file_snapshots != snapshot.file_snapshots:
            snapshot.status = RollbackStatus.RECOVERY_FAILED
            raise RuntimeError("Snapshot persistence verification failed")
        logger.info(
            "RollbackEngine: snapshot created repair=%s files=%d",
            snapshot.repair_id,
            len(snapshot.file_snapshots),
        )
        return snapshot

    def rollback(self, snapshot: RepairSnapshot, reason: str = "") -> RollbackResult:
        """Restore captured files and independently verify their disk state."""
        snapshot.status = RollbackStatus.ROLLING_BACK
        snapshot.rollback_reason = reason
        snapshot.verification_passed = False
        snapshot.verification_details = ""
        self._update_snapshot_status(snapshot)

        updates: list[tuple[Path, bytes | None, str | None]] = []
        for fs in snapshot.file_snapshots:
            target = canonical_target(self._project_root, fs.file_path)
            if fs.exists:
                updates.append((target, fs.content.encode("utf-8"), fs.sha256))
            else:
                updates.append((target, None, None))

        transaction_error = ""
        try:
            apply_transaction(updates)
        except Exception as exc:
            transaction_error = str(exc)
            logger.error("RollbackEngine: restore transaction failed: %s", exc)

        restored, failed = self._partition_recovery(snapshot)
        verified = not failed and not transaction_error
        snapshot.verification_passed = verified
        snapshot.verification_details = (
            f"Restored {len(restored)} files, {len(failed)} failed."
            + (f" Transaction error: {transaction_error}" if transaction_error else "")
        )
        snapshot.rollback_at = datetime.now(UTC)
        snapshot.status = RollbackStatus.ROLLED_BACK if verified else RollbackStatus.RECOVERY_FAILED

        persistence_error = ""
        try:
            self._update_snapshot_status(snapshot)
        except Exception as exc:
            persistence_error = str(exc)
            logger.critical("RollbackEngine: could not persist recovery result: %s", exc)

        result = RollbackResult(
            repair_id=snapshot.repair_id,
            snapshot_id=snapshot.snapshot_id,
            success=verified and not persistence_error,
            restored_files=restored,
            failed_files=failed,
            error="; ".join(filter(None, [transaction_error, persistence_error])),
            verified=verified,
        )
        if not result.success:
            logger.critical(
                "ROLLBACK FAILURE: repair=%s failed=%s error=%s",
                snapshot.repair_id,
                failed,
                result.error,
            )
        return result

    def mark_verified(self, snapshot: RepairSnapshot, details: str = "") -> None:
        """Persist the successful post-repair snapshot outcome."""
        snapshot.status = RollbackStatus.VERIFIED
        snapshot.verification_passed = True
        snapshot.verification_details = details or "Post-repair validation passed"
        self._update_snapshot_status(snapshot)

    def verify_recovery(self, snapshot: RepairSnapshot) -> bool:
        """Compare fresh disk bytes with the durable snapshot hashes."""
        _restored, failed = self._partition_recovery(snapshot)
        return not failed

    def _partition_recovery(self, snapshot: RepairSnapshot) -> tuple[list[str], list[str]]:
        restored: list[str] = []
        failed: list[str] = []
        for fs in snapshot.file_snapshots:
            try:
                target = canonical_target(self._project_root, fs.file_path)
                if not fs.exists:
                    matches = not target.exists()
                else:
                    matches = target.is_file() and hash_bytes(target.read_bytes()) == fs.sha256
                (restored if matches else failed).append(fs.file_path)
            except (OSError, ValueError):
                failed.append(fs.file_path)
        return restored, failed

    def _persist_snapshot(self, snapshot: RepairSnapshot) -> None:
        self.conn.execute(
            """INSERT INTO repair_snapshots
               (snapshot_id,repair_id,plan_id,patch_id,git_state,status,
                created_at,rollback_at,rollback_reason,
                verification_passed,verification_details,file_snapshots)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (snapshot.snapshot_id, snapshot.repair_id, snapshot.plan_id,
             snapshot.patch_id, snapshot.git_state, snapshot.status.value,
             snapshot.created_at.isoformat(), "", snapshot.rollback_reason,
             int(snapshot.verification_passed), snapshot.verification_details,
             json.dumps([item.model_dump() for item in snapshot.file_snapshots])),
        )
        self.conn.commit()

    def _update_snapshot_status(self, snapshot: RepairSnapshot) -> None:
        cursor = self.conn.execute(
            """UPDATE repair_snapshots
               SET status=?, rollback_at=?, rollback_reason=?,
                   verification_passed=?, verification_details=?
               WHERE snapshot_id=?""",
            (snapshot.status.value,
             snapshot.rollback_at.isoformat() if snapshot.rollback_at else "",
             snapshot.rollback_reason,
             int(snapshot.verification_passed),
             snapshot.verification_details,
             snapshot.snapshot_id),
        )
        if cursor.rowcount != 1:
            raise RuntimeError(f"Snapshot not found: {snapshot.snapshot_id}")
        self.conn.commit()

    def get_snapshot(self, snapshot_id: str) -> RepairSnapshot | None:
        row = self.conn.execute(
            "SELECT * FROM repair_snapshots WHERE snapshot_id=?", (snapshot_id,)
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["file_snapshots"])
        items = data.get("file_snapshots", []) if isinstance(data, dict) else data
        return RepairSnapshot(
            snapshot_id=row["snapshot_id"],
            repair_id=row["repair_id"],
            plan_id=row["plan_id"],
            patch_id=row["patch_id"],
            file_snapshots=[FileSnapshot(**item) for item in items],
            git_state=row["git_state"],
            status=RollbackStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            rollback_at=datetime.fromisoformat(row["rollback_at"]) if row["rollback_at"] else None,
            rollback_reason=row["rollback_reason"],
            verification_passed=bool(row["verification_passed"]),
            verification_details=row["verification_details"],
        )

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
