"""UDL Subsystem 3 — Data Protection & Privacy Guard (DPPG).

Maintains a DataAsset inventory, classifies data by sensitivity, monitors
file integrity via SHA-256 hashes, detects unauthorized access, and links
each sensitive asset to a DRR RecoveryReference.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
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

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS dppg_data_assets (
    asset_id        TEXT PRIMARY KEY,
    path            TEXT NOT NULL UNIQUE,
    classification  TEXT NOT NULL DEFAULT 'internal',
    sha256          TEXT NOT NULL DEFAULT '',
    size_bytes      INTEGER DEFAULT 0,
    last_scanned    TEXT NOT NULL,
    recovery_ref    TEXT NOT NULL DEFAULT '',
    metadata        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_dda_class ON dppg_data_assets(classification);
CREATE INDEX IF NOT EXISTS idx_dda_path ON dppg_data_assets(path);

CREATE TABLE IF NOT EXISTS dppg_integrity_records (
    record_id   TEXT PRIMARY KEY,
    asset_id    TEXT NOT NULL,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_asset ON dppg_integrity_records(asset_id);

CREATE TABLE IF NOT EXISTS dppg_access_events (
    event_id    TEXT PRIMARY KEY,
    asset_id    TEXT NOT NULL,
    path        TEXT NOT NULL,
    access_type TEXT NOT NULL DEFAULT 'read',
    process_pid INTEGER,
    process_name TEXT NOT NULL DEFAULT '',
    identity    TEXT NOT NULL DEFAULT '',
    authorized  INTEGER NOT NULL DEFAULT 1,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dae_asset ON dppg_access_events(asset_id);
CREATE INDEX IF NOT EXISTS idx_dae_unauth ON dppg_access_events(authorized) WHERE authorized = 0;

CREATE TABLE IF NOT EXISTS dppg_exposure_findings (
    finding_id  TEXT PRIMARY KEY,
    asset_id    TEXT NOT NULL,
    path        TEXT NOT NULL,
    classification TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    process_identity TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL
);
"""

# Classification rules: patterns that indicate higher sensitivity
_CLASSIFICATION_RULES: list[dict[str, Any]] = [
    {"pattern": re.compile(r"(password|passwd|secret|api.?key|token|credential|private.?key)", re.I),
     "classification": "secret", "source": "content"},
    {"pattern": re.compile(r"\.(env|pem|pfx|p12|key|crt|cer)$", re.I),
     "classification": "secret", "source": "extension"},
    {"pattern": re.compile(r"(ssn|social.security|passport|credit.card|cvv)", re.I),
     "classification": "confidential", "source": "content"},
    {"pattern": re.compile(r"\.(db|sqlite|sqlite3|mdf|bak)$", re.I),
     "classification": "confidential", "source": "extension"},
    {"pattern": re.compile(r"(internal|confidential|proprietary|not.for.distribution)", re.I),
     "classification": "internal", "source": "content"},
]


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return ""


def _classify_file(path: str) -> str:
    """Determine DataClassification for a file based on extension and content."""
    p = Path(path)
    # Extension rules first
    for rule in _CLASSIFICATION_RULES:
        if rule["source"] == "extension" and rule["pattern"].search(p.name):
            return rule["classification"]
    # Content rules (max 64KB)
    try:
        if p.stat().st_size < 64 * 1024:
            content = p.read_text(encoding="utf-8", errors="ignore")
            for rule in _CLASSIFICATION_RULES:
                if rule["source"] == "content" and rule["pattern"].search(content):
                    return rule["classification"]
    except (OSError, PermissionError):
        pass
    return "internal"


class DataAsset(BaseModel):
    asset_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    path: str
    classification: str = "internal"
    sha256: str = ""
    size_bytes: int = 0
    last_scanned: datetime = Field(default_factory=lambda: datetime.now(UTC))
    recovery_ref: str = ""


class DataProtectionPrivacyGuard:
    """DPPG engine — data classification, integrity, and access monitoring."""

    SCAN_INTERVAL_S = 300  # 5 minutes

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
        watched_dirs: list[str] | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
        self._watched_dirs = watched_dirs or []
        self._conn: sqlite3.Connection | None = None
        self._running = False
        self._scan_thread: threading.Thread | None = None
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
        self._scan_thread = threading.Thread(
            target=self._scan_loop, daemon=True, name="dppg-scan"
        )
        self._scan_thread.start()
        logger.info("DPPG: started monitoring %d directories", len(self._watched_dirs))

    def stop(self) -> None:
        self._running = False

    def _scan_loop(self) -> None:
        # Initial scan
        self.scan_all()
        while self._running:
            time.sleep(self.SCAN_INTERVAL_S)
            self.scan_all()

    # ── Inventory & classification ────────────────────────────────────

    def scan_all(self) -> int:
        """Scan all watched directories. Returns count of assets discovered."""
        total = 0
        for directory in self._watched_dirs:
            total += self.scan_directory(directory)
        return total

    def scan_directory(self, directory: str) -> int:
        """Scan a directory, classify files, check integrity."""
        count = 0
        try:
            for root, _, files in os.walk(directory):
                for fname in files:
                    path = str(Path(root) / fname)
                    try:
                        self.inventory_file(path)
                        count += 1
                    except Exception:
                        pass
        except Exception as exc:
            logger.error("DPPG: scan failed for %s: %s", directory, exc)
        return count

    def inventory_file(self, path: str) -> DataAsset:
        """Classify and hash a single file, detecting integrity changes."""
        classification = _classify_file(path)
        sha256 = _sha256_file(path)
        size = 0
        try:
            size = Path(path).stat().st_size
        except OSError:
            pass

        # Check existing asset
        existing = self.conn.execute(
            "SELECT * FROM dppg_data_assets WHERE path=?", (path,)
        ).fetchone()

        if existing:
            asset_id = existing["asset_id"]
            # Integrity check
            if existing["sha256"] and sha256 and existing["sha256"] != sha256:
                self._emit_integrity_mismatch(path, existing["sha256"], sha256, classification)
            # Update
            self.conn.execute(
                """UPDATE dppg_data_assets
                   SET classification=?, sha256=?, size_bytes=?, last_scanned=?
                   WHERE path=?""",
                (classification, sha256, size, datetime.now(UTC).isoformat(), path),
            )
        else:
            asset_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO dppg_data_assets
                   (asset_id, path, classification, sha256, size_bytes, last_scanned)
                   VALUES (?,?,?,?,?,?)""",
                (asset_id, path, classification, sha256, size, datetime.now(UTC).isoformat()),
            )
            # Create FileIntegrityRecord
            if sha256:
                self._record_integrity(asset_id, path, sha256)

        self.conn.commit()
        return DataAsset(asset_id=asset_id, path=path, classification=classification,
                         sha256=sha256, size_bytes=size)

    def _record_integrity(self, asset_id: str, path: str, sha256: str) -> None:
        try:
            record_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO dppg_integrity_records
                   (record_id, asset_id, path, sha256, recorded_at)
                   VALUES (?,?,?,?,?)""",
                (record_id, asset_id, path, sha256, datetime.now(UTC).isoformat()),
            )
            self.conn.commit()
        except Exception:
            pass

    def _emit_integrity_mismatch(
        self, path: str, expected: str, actual: str, classification: str
    ) -> None:
        logger.warning("DPPG: integrity mismatch %s", path)
        if self._bus:
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.DPPG,
                    event_type=EventType.INTEGRITY_MISMATCH,
                    severity=EventSeverity.HIGH,
                    payload={
                        "path": path,
                        "classification": classification,
                        "expected_hash": expected[:16] + "...",
                        "actual_hash": actual[:16] + "...",
                    },
                    correlation_id=path,
                ))
            except Exception as exc:
                logger.error("DPPG: event publish failed: %s", exc)

    # ── Access recording ──────────────────────────────────────────────

    def record_access(
        self,
        path: str,
        access_type: str = "read",
        process_pid: int | None = None,
        process_name: str = "",
        identity: str = "",
        authorized: bool = True,
    ) -> None:
        """Record a DataAccessEvent."""
        row = self.conn.execute(
            "SELECT asset_id, classification FROM dppg_data_assets WHERE path=?", (path,)
        ).fetchone()
        if not row:
            return
        asset_id = row["asset_id"]
        classification = row["classification"]

        event_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT INTO dppg_access_events
               (event_id, asset_id, path, access_type, process_pid, process_name,
                identity, authorized, recorded_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (event_id, asset_id, path, access_type, process_pid, process_name,
             identity, int(authorized), datetime.now(UTC).isoformat()),
        )
        self.conn.commit()

        # Emit ExposureFinding for unauthorized access to CONFIDENTIAL/SECRET
        if not authorized and classification in ("confidential", "secret"):
            finding_id = str(uuid.uuid4())[:16]
            self.conn.execute(
                """INSERT INTO dppg_exposure_findings
                   (finding_id, asset_id, path, classification, description,
                    process_identity, detected_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (finding_id, asset_id, path, classification,
                 f"Unauthorized {access_type} of {classification} data",
                 f"{process_name}({process_pid}) / {identity}",
                 datetime.now(UTC).isoformat()),
            )
            self.conn.commit()
            if self._bus:
                try:
                    self._bus.publish(UnifiedSecurityEvent(
                        source_subsystem=SubsystemID.DPPG,
                        event_type=EventType.EXPOSURE_FINDING,
                        severity=EventSeverity.HIGH,
                        payload={
                            "finding_id": finding_id,
                            "path": path,
                            "classification": classification,
                            "process_name": process_name,
                            "process_pid": process_pid,
                            "identity": identity,
                            "access_type": access_type,
                        },
                        correlation_id=asset_id,
                    ))
                except Exception as exc:
                    logger.error("DPPG: event publish failed: %s", exc)

    def get_assets(self, classification: str = "", limit: int = 100) -> list[dict[str, Any]]:
        if classification:
            rows = self.conn.execute(
                "SELECT * FROM dppg_data_assets WHERE classification=? LIMIT ?",
                (classification, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM dppg_data_assets LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None


# (os is imported at the top of the file via the standard import block)
