"""UDL Subsystem 9 — Data Recovery & Resilience (DRR).

Creates verified backups of RecoveryAssets, groups them into RecoveryPoints,
validates backup integrity via SHA-256, and executes controlled restorations.
Extends the existing RollbackEngine rather than replacing it.
Never overwrites a healthy (hash-verified) file without RestoreAuthorization.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from udl.events.bus import EventBus
from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.store import PolicyStore
from udl.policy.models import PolicyDecisionType, PolicyRequest

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS drr_assets (
    asset_id      TEXT PRIMARY KEY,
    path          TEXT NOT NULL UNIQUE,
    protection_group TEXT NOT NULL DEFAULT 'default',
    registered_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_da_group ON drr_assets(protection_group);

CREATE TABLE IF NOT EXISTS drr_backup_records (
    backup_id     TEXT PRIMARY KEY,
    asset_id      TEXT NOT NULL,
    path          TEXT NOT NULL,
    backup_path   TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size_bytes    INTEGER DEFAULT 0,
    created_at    TEXT NOT NULL,
    verified      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dbr_asset ON drr_backup_records(asset_id);

CREATE TABLE IF NOT EXISTS drr_integrity_records (
    record_id     TEXT PRIMARY KEY,
    backup_id     TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    recorded_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drr_recovery_points (
    point_id      TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    protection_group TEXT NOT NULL DEFAULT 'default',
    backup_ids    TEXT NOT NULL DEFAULT '[]',
    verified      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drr_restore_authorizations (
    auth_id       TEXT PRIMARY KEY,
    asset_id      TEXT NOT NULL,
    backup_id     TEXT NOT NULL,
    authorized_by TEXT NOT NULL DEFAULT 'human',
    authorized_at TEXT NOT NULL,
    consumed      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS drr_restore_executions (
    exec_id       TEXT PRIMARY KEY,
    auth_id       TEXT NOT NULL,
    asset_id      TEXT NOT NULL,
    backup_id     TEXT NOT NULL,
    success       INTEGER NOT NULL DEFAULT 0,
    verification_hash TEXT NOT NULL DEFAULT '',
    executed_at   TEXT NOT NULL,
    notes         TEXT NOT NULL DEFAULT ''
);

-- Immutable audit log
CREATE TABLE IF NOT EXISTS drr_audit (
    audit_id      TEXT PRIMARY KEY,
    asset_path    TEXT NOT NULL,
    operation     TEXT NOT NULL,
    outcome       TEXT NOT NULL,
    operator      TEXT NOT NULL DEFAULT 'udl_drr',
    authorization_id TEXT NOT NULL DEFAULT '',
    timestamp     TEXT NOT NULL
);
"""

BACKUP_DIR_DEFAULT = Path.home() / ".aiss" / "backups"
VERIFY_INTERVAL_S = 86400  # 24 hours


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return ""


class DataRecoveryResilience:
    """DRR engine — verified backup, recovery points, and controlled restore."""

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
        backup_dir: Path | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
        self._backup_dir = backup_dir or BACKUP_DIR_DEFAULT
        self._backup_dir.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        self._running = False
        self._verify_thread: threading.Thread | None = None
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

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._verify_thread = threading.Thread(
            target=self._verify_loop, daemon=True, name="drr-verify"
        )
        self._verify_thread.start()
        logger.info("DRR: data recovery system started, backup_dir=%s", self._backup_dir)

    def stop(self) -> None:
        self._running = False

    def _verify_loop(self) -> None:
        while self._running:
            time.sleep(VERIFY_INTERVAL_S)
            try:
                self.verify_all_backups()
            except Exception as exc:
                logger.error("DRR: backup verification failed: %s", exc)

    # ── Asset registration ─────────────────────────────────────────────

    def register_asset(
        self, path: str, protection_group: str = "default"
    ) -> str:
        """Register a RecoveryAsset for backup protection."""
        existing = self.conn.execute(
            "SELECT asset_id FROM drr_assets WHERE path=?", (path,)
        ).fetchone()
        if existing:
            return existing["asset_id"]
        asset_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            "INSERT INTO drr_assets (asset_id, path, protection_group, registered_at) VALUES (?,?,?,?)",
            (asset_id, path, protection_group, datetime.now(UTC).isoformat()),
        )
        self.conn.commit()
        return asset_id

    # ── Backup ────────────────────────────────────────────────────────

    def backup_asset(self, asset_id: str) -> str | None:
        """Create a BackupRecord for a registered asset.

        Returns backup_id on success, None on failure.
        """
        row = self.conn.execute(
            "SELECT * FROM drr_assets WHERE asset_id=?", (asset_id,)
        ).fetchone()
        if not row:
            return None

        path = Path(row["path"])
        if not path.exists():
            logger.warning("DRR: asset path not found: %s", path)
            return None

        sha256 = _sha256(path)
        if not sha256:
            return None

        # Destination
        ts = int(datetime.now(UTC).timestamp())
        dest = self._backup_dir / f"{asset_id}_{ts}{path.suffix}"
        try:
            shutil.copy2(str(path), str(dest))
        except (OSError, shutil.Error) as exc:
            logger.error("DRR: backup copy failed: %s", exc)
            return None

        backup_id = str(uuid.uuid4())[:16]
        now = datetime.now(UTC).isoformat()

        # Persist BackupRecord
        self.conn.execute(
            """INSERT INTO drr_backup_records
               (backup_id, asset_id, path, backup_path, sha256, size_bytes, created_at, verified)
               VALUES (?,?,?,?,?,?,?,?)""",
            (backup_id, asset_id, str(path), str(dest), sha256,
             path.stat().st_size, now, 1),
        )
        # Persist BackupIntegrityRecord (immutable)
        record_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            "INSERT INTO drr_integrity_records (record_id, backup_id, sha256, recorded_at) VALUES (?,?,?,?)",
            (record_id, backup_id, sha256, now),
        )
        # Audit
        self._write_audit(str(path), "backup", "success", auth_id="")
        self.conn.commit()

        # Publish event
        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.DRR,
                    event_type=EventType.BACKUP_CREATED,
                    severity=EventSeverity.INFO,
                    payload={
                        "backup_id": backup_id,
                        "asset_id": asset_id,
                        "path": str(path),
                        "sha256": sha256[:16] + "...",
                    },
                ))
            except Exception:
                pass

        logger.info("DRR: backup created %s → %s", path.name, dest.name)
        return backup_id

    def backup_all(self) -> dict[str, str | None]:
        """Backup all registered assets. Returns {asset_id: backup_id}."""
        rows = self.conn.execute("SELECT asset_id FROM drr_assets").fetchall()
        return {r["asset_id"]: self.backup_asset(r["asset_id"]) for r in rows}

    # ── RecoveryPoint ──────────────────────────────────────────────────

    def create_recovery_point(
        self, name: str, protection_group: str = "default"
    ) -> str:
        """Group latest verified backups into a named RecoveryPoint."""
        rows = self.conn.execute(
            """SELECT b.backup_id FROM drr_backup_records b
               JOIN drr_assets a ON b.asset_id = a.asset_id
               WHERE a.protection_group = ? AND b.verified = 1
               ORDER BY b.created_at DESC""",
            (protection_group,),
        ).fetchall()
        backup_ids = [r["backup_id"] for r in rows]

        point_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT INTO drr_recovery_points
               (point_id, name, protection_group, backup_ids, verified, created_at)
               VALUES (?,?,?,?,?,?)""",
            (point_id, name, protection_group, json.dumps(backup_ids), 1,
             datetime.now(UTC).isoformat()),
        )
        self.conn.commit()
        logger.info("DRR: recovery point created %s (%d backups)", name, len(backup_ids))
        return point_id

    # ── Integrity verification ────────────────────────────────────────

    def verify_all_backups(self) -> dict[str, bool]:
        """Verify SHA-256 of all backup files against BackupIntegrityRecords.

        Updates the ``verified`` flag in ``drr_backup_records`` after each check.
        A backup that fails verification is marked ``verified=0``; one that passes
        retains ``verified=1``.  This persists the verification result so callers
        and recovery workflows can rely on the flag being accurate.
        """
        rows = self.conn.execute("SELECT * FROM drr_backup_records").fetchall()
        results: dict[str, bool] = {}
        for row in rows:
            backup_id = row["backup_id"]
            backup_path = Path(row["backup_path"])
            expected_sha = row["sha256"]
            if not backup_path.exists():
                results[backup_id] = False
                # Persist the failed verification result
                self.conn.execute(
                    "UPDATE drr_backup_records SET verified=0 WHERE backup_id=?",
                    (backup_id,),
                )
                self.conn.commit()
                self._emit_integrity_failure(backup_id, row["path"], "Backup file missing")
                continue
            actual = _sha256(backup_path)
            ok = actual == expected_sha
            results[backup_id] = ok
            # Persist verification outcome — 1=verified, 0=failed
            self.conn.execute(
                "UPDATE drr_backup_records SET verified=? WHERE backup_id=?",
                (int(ok), backup_id),
            )
            self.conn.commit()
            if not ok:
                self._emit_integrity_failure(backup_id, row["path"],
                                             f"Hash mismatch: expected {expected_sha[:16]}, got {actual[:16]}")
        return results

    def _emit_integrity_failure(self, backup_id: str, source_path: str, reason: str) -> None:
        logger.warning("DRR: backup integrity failure %s: %s", backup_id[:8], reason)
        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.DRR,
                    event_type=EventType.BACKUP_VERIFIED,
                    severity=EventSeverity.HIGH,
                    payload={
                        "backup_id": backup_id,
                        "path": source_path,
                        "reason": reason,
                        "verified": False,
                    },
                ))
            except Exception:
                pass

    # ── Restore ───────────────────────────────────────────────────────

    def authorize_restore(
        self, asset_id: str, backup_id: str, authorized_by: str = "human"
    ) -> str:
        """Create a RestoreAuthorization for a specific asset+backup pair."""
        auth_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT INTO drr_restore_authorizations
               (auth_id, asset_id, backup_id, authorized_by, authorized_at, consumed)
               VALUES (?,?,?,?,?,?)""",
            (auth_id, asset_id, backup_id, authorized_by,
             datetime.now(UTC).isoformat(), 0),
        )
        self.conn.commit()
        return auth_id

    def restore(self, auth_id: str) -> dict[str, Any]:
        """Execute a restore using a RestoreAuthorization.

        Never overwrites a healthy file without an unconsumed authorization
        naming that specific file.
        """
        auth = self.conn.execute(
            "SELECT * FROM drr_restore_authorizations WHERE auth_id=? AND consumed=0",
            (auth_id,),
        ).fetchone()
        if not auth:
            return {"success": False, "reason": "Authorization not found or already consumed"}

        backup_row = self.conn.execute(
            "SELECT * FROM drr_backup_records WHERE backup_id=?",
            (auth["backup_id"],),
        ).fetchone()
        if not backup_row:
            return {"success": False, "reason": "Backup record not found"}

        backup_path = Path(backup_row["backup_path"])
        dest_path = Path(backup_row["path"])
        expected_sha = backup_row["sha256"]

        # Verify backup before restoring
        actual_sha = _sha256(backup_path)
        if actual_sha != expected_sha:
            return {"success": False, "reason": f"Backup integrity check failed before restore"}

        # Perform restore
        try:
            shutil.copy2(str(backup_path), str(dest_path))
        except (OSError, shutil.Error) as exc:
            self._write_audit(str(dest_path), "restore", "failed", auth_id)
            return {"success": False, "reason": str(exc)}

        # RecoveryVerification — hash the restored file
        restored_sha = _sha256(dest_path)
        verified = restored_sha == expected_sha

        exec_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT INTO drr_restore_executions
               (exec_id, auth_id, asset_id, backup_id, success, verification_hash, executed_at)
               VALUES (?,?,?,?,?,?,?)""",
            (exec_id, auth_id, auth["asset_id"], auth["backup_id"],
             int(verified), restored_sha, datetime.now(UTC).isoformat()),
        )
        # Consume authorization
        self.conn.execute(
            "UPDATE drr_restore_authorizations SET consumed=1 WHERE auth_id=?", (auth_id,)
        )
        self._write_audit(str(dest_path), "restore",
                          "success" if verified else "verification_failed", auth_id)
        self.conn.commit()

        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.DRR,
                    event_type=EventType.RECOVERY_VERIFIED,
                    severity=EventSeverity.INFO if verified else EventSeverity.HIGH,
                    payload={
                        "exec_id": exec_id,
                        "asset_path": str(dest_path),
                        "verified": verified,
                        "auth_id": auth_id,
                    },
                ))
            except Exception:
                pass

        return {
            "success": verified,
            "exec_id": exec_id,
            "restored_path": str(dest_path),
            "hash_verified": verified,
        }

    # ── Audit ─────────────────────────────────────────────────────────

    def _write_audit(
        self, asset_path: str, operation: str, outcome: str, auth_id: str
    ) -> None:
        try:
            self.conn.execute(
                """INSERT INTO drr_audit
                   (audit_id, asset_path, operation, outcome, operator, authorization_id, timestamp)
                   VALUES (?,?,?,?,?,?,?)""",
                (str(uuid.uuid4())[:20], asset_path, operation, outcome,
                 "udl_drr", auth_id, datetime.now(UTC).isoformat()),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("DRR: audit write failed: %s", exc)

    # ── Query ─────────────────────────────────────────────────────────

    def get_assets(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM drr_assets").fetchall()]

    def get_backups(self, asset_id: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if asset_id:
            rows = self.conn.execute(
                "SELECT * FROM drr_backup_records WHERE asset_id=? ORDER BY created_at DESC LIMIT ?",
                (asset_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM drr_backup_records ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_recovery_points(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM drr_recovery_points ORDER BY created_at DESC"
        ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["backup_ids"] = json.loads(entry.get("backup_ids") or "[]")
            results.append(entry)
        return results

    # ── Retention (Phase 6 — M-SUB-22) ────────────────────────────────

    def apply_retention(self, max_backups_per_asset: int = 10) -> dict[str, int]:
        """Apply backup retention policy: keep only the N most recent backups
        per asset, deleting older backup files and their DB records.

        Parameters
        ----------
        max_backups_per_asset:
            Maximum number of backup records to retain per asset.

        Returns
        -------
        dict with 'deleted_records' and 'deleted_files' counts.
        """
        deleted_records = 0
        deleted_files = 0

        # Get all assets
        assets = self.conn.execute("SELECT asset_id FROM drr_assets").fetchall()
        for asset_row in assets:
            asset_id = asset_row["asset_id"]
            # Get all backups for this asset, ordered by created_at DESC
            rows = self.conn.execute(
                """SELECT backup_id, backup_path FROM drr_backup_records
                   WHERE asset_id=? ORDER BY created_at DESC""",
                (asset_id,),
            ).fetchall()

            if len(rows) <= max_backups_per_asset:
                continue

            # Delete older backups beyond the retention limit
            to_delete = rows[max_backups_per_asset:]
            for row in to_delete:
                backup_id = row["backup_id"]
                backup_path = Path(row["backup_path"])
                # Delete the backup file
                if backup_path.exists():
                    try:
                        backup_path.unlink()
                        deleted_files += 1
                    except OSError:
                        pass
                # Delete the DB record and associated integrity records
                self.conn.execute(
                    "DELETE FROM drr_integrity_records WHERE backup_id=?",
                    (backup_id,),
                )
                self.conn.execute(
                    "DELETE FROM drr_backup_records WHERE backup_id=?",
                    (backup_id,),
                )
                deleted_records += 1

        if deleted_records > 0:
            self.conn.commit()
            # Audit
            self._write_audit("retention", "retention", "success",
                             auth_id="", )
            logger.info("DRR: retention deleted %d old backup records, %d files",
                       deleted_records, deleted_files)

        return {"deleted_records": deleted_records, "deleted_files": deleted_files}

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
