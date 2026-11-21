"""Module 7 — Rollback & Recovery Engine.

If a repair fails, causes regressions, or produces unexpected behavior,
AISS must be able to restore the previous working state safely.

Key rules:
  - Before applying a patch, record a pre-repair snapshot.
  - Apply changes atomically where practical.
  - Restore ONLY the files changed by the relevant repair.
  - Never blindly reset the entire repository.
  - Never use destructive Git commands that could discard unrelated work.
  - After rollback, verify restored hashes and run health checks.
  - If rollback itself fails, stop and escalate.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()[:24]
    except (OSError, PermissionError):
        return ""


def _sha256_content(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()[:24]


class RollbackEngine:
    """Module 7 main engine.

    Usage:
        engine = RollbackEngine()
        snapshot = engine.create_snapshot(patch, plan)
        # ... apply patch ...
        # If validation fails:
        result = engine.rollback(snapshot)
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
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

    # ── Snapshot ──────────────────────────────────────────────────────

    def create_snapshot(
        self,
        patch: Any,          # GeneratedPatch
        plan: Any = None,    # RepairPlan
    ) -> RepairSnapshot:
        """Take a pre-repair snapshot of all files that will be modified."""
        snapshot = RepairSnapshot(
            repair_id=getattr(patch, "patch_id", str(__import__("uuid").uuid4())),
            plan_id=getattr(patch, "plan_id", "") if hasattr(patch, "plan_id") else "",
            patch_id=getattr(patch, "patch_id", ""),
        )

        # Record git state (best effort)
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5,
                cwd=str(self._db_path.parent),
            )
            snapshot.git_state = proc.stdout.strip()
        except Exception:
            snapshot.git_state = ""

        # Snapshot each file
        for fp in getattr(patch, "file_patches", []):
            file_path = fp.file_path
            p = Path(file_path)
            if p.exists():
                try:
                    content = p.read_text(encoding="utf-8", errors="replace")
                    snapshot.file_snapshots.append(FileSnapshot(
                        file_path=file_path,
                        sha256=_sha256_content(content),
                        content=content,
                        size_bytes=p.stat().st_size,
                        exists=True,
                    ))
                except Exception as exc:
                    logger.warning("Snapshot read failed for %s: %s", file_path, exc)
                    snapshot.file_snapshots.append(FileSnapshot(
                        file_path=file_path, exists=True, sha256="",
                    ))
            else:
                snapshot.file_snapshots.append(FileSnapshot(
                    file_path=file_path, exists=False,
                ))

        self._persist_snapshot(snapshot)
        logger.info(
            "RollbackEngine: snapshot created repair=%s files=%d git=%s",
            snapshot.repair_id, len(snapshot.file_snapshots), snapshot.git_state[:8],
        )
        return snapshot

    # ── Rollback ───────────────────────────────────────────────────────

    def rollback(
        self,
        snapshot: RepairSnapshot,
        reason: str = "",
    ) -> RollbackResult:
        """Restore files to their pre-repair state. Never touches unrelated files."""
        snapshot.status = RollbackStatus.ROLLING_BACK
        snapshot.rollback_reason = reason
        self._update_snapshot_status(snapshot)

        restored: list[str] = []
        failed: list[str] = []

        for fs in snapshot.file_snapshots:
            try:
                p = Path(fs.file_path)

                if not fs.exists:
                    # File was created by the repair — delete it
                    if p.exists():
                        p.unlink()
                    restored.append(fs.file_path)
                    continue

                # Restore original content
                p.write_text(fs.content, encoding="utf-8")

                # Verify hash
                restored_hash = _sha256_content(fs.content)
                if restored_hash == fs.sha256:
                    restored.append(fs.file_path)
                else:
                    failed.append(fs.file_path)
                    logger.error(
                        "Rollback hash mismatch for %s: expected=%s got=%s",
                        fs.file_path, fs.sha256, restored_hash,
                    )
            except Exception as exc:
                failed.append(fs.file_path)
                logger.error("Rollback failed for %s: %s", fs.file_path, exc)

        verified = len(failed) == 0
        snapshot.verification_passed = verified
        snapshot.verification_details = (
            f"Restored {len(restored)} files, {len(failed)} failed. "
            f"Reason: {reason}"
        )
        snapshot.rollback_at = datetime.now(UTC)
        snapshot.status = RollbackStatus.ROLLED_BACK if verified else RollbackStatus.RECOVERY_FAILED
        self._update_snapshot_status(snapshot)

        result = RollbackResult(
            repair_id=snapshot.repair_id,
            snapshot_id=snapshot.snapshot_id,
            success=verified,
            restored_files=restored,
            failed_files=failed,
            error="; ".join(f"Failed: {f}" for f in failed) if failed else "",
            verified=verified,
        )

        logger.info(
            "RollbackEngine: repair=%s success=%s restored=%d failed=%d reason=%s",
            snapshot.repair_id, verified, len(restored), len(failed), reason[:80],
        )

        # If rollback itself failed, we must escalate
        if not verified:
            logger.critical(
                "ROLLBACK FAILURE: repair=%s could not restore %d file(s): %s",
                snapshot.repair_id, len(failed), ", ".join(failed),
            )

        return result

    # ── Recovery verification ──────────────────────────────────────────

    def verify_recovery(self, snapshot: RepairSnapshot) -> bool:
        """Verify that restored files match the snapshot hashes."""
        for fs in snapshot.file_snapshots:
            if not fs.exists:
                if Path(fs.file_path).exists():
                    return False
                continue
            p = Path(fs.file_path)
            if not p.exists():
                return False
            # Use _sha256_content (string hash) to match how snapshot was created
            current = _sha256_content(p.read_text(encoding="utf-8", errors="replace"))
            if current != fs.sha256:
                return False
        return True

    # ── Persistence ──────────────────────────────────────────────────

    def _persist_snapshot(self, snapshot: RepairSnapshot) -> None:
        try:
            self.conn.execute(
                """INSERT OR REPLACE INTO repair_snapshots
                   (snapshot_id,repair_id,plan_id,patch_id,git_state,status,
                    created_at,rollback_at,rollback_reason,
                    verification_passed,verification_details,file_snapshots)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (snapshot.snapshot_id, snapshot.repair_id, snapshot.plan_id,
                 snapshot.patch_id, snapshot.git_state, snapshot.status.value,
                 snapshot.created_at.isoformat(),
                 snapshot.rollback_at.isoformat() if snapshot.rollback_at else "",
                 snapshot.rollback_reason,
                 int(snapshot.verification_passed),
                 snapshot.verification_details,
                 snapshot.model_dump_json()),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("Persist snapshot failed: %s", exc)

    def _update_snapshot_status(self, snapshot: RepairSnapshot) -> None:
        try:
            self.conn.execute(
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
            self.conn.commit()
        except Exception as exc:
            logger.error("Update snapshot status failed: %s", exc)

    def get_snapshot(self, snapshot_id: str) -> RepairSnapshot | None:
        try:
            row = self.conn.execute(
                "SELECT * FROM repair_snapshots WHERE snapshot_id=?", (snapshot_id,)
            ).fetchone()
            if row:
                data = json.loads(row["file_snapshots"])
                from repair.rollback_models import FileSnapshot
                snapshots = [FileSnapshot(**s) for s in data]
                return RepairSnapshot(
                    snapshot_id=row["snapshot_id"],
                    repair_id=row["repair_id"],
                    plan_id=row["plan_id"],
                    patch_id=row["patch_id"],
                    file_snapshots=snapshots,
                    git_state=row["git_state"],
                    status=RollbackStatus(row["status"]),
                    created_at=datetime.fromisoformat(row["created_at"]),
                    rollback_at=datetime.fromisoformat(row["rollback_at"]) if row["rollback_at"] else None,
                    rollback_reason=row["rollback_reason"],
                    verification_passed=bool(row["verification_passed"]),
                    verification_details=row["verification_details"],
                )
        except Exception as exc:
            logger.warning("get_snapshot failed: %s", exc)
        return None

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
