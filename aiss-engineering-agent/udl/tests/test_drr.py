"""Tests for DRR — Data Recovery & Resilience.

Verifies: asset registration, backup creation with integrity, recovery
points, restore with authorization, post-restore verification, audit.
"""

from __future__ import annotations

import shutil

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID


class TestDrrAssetRegistration:
    """Tests for recovery asset registration."""

    def test_register_asset(self, drr, tmp_path):
        f = tmp_path / "important.txt"
        f.write_text("important data")
        asset_id = drr.register_asset(str(f), protection_group="critical")
        assert asset_id

    def test_duplicate_registration_returns_same_id(self, drr, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("data")
        id1 = drr.register_asset(str(f))
        id2 = drr.register_asset(str(f))
        assert id1 == id2


class TestDrrBackup:
    """Tests for backup creation and integrity."""

    def test_backup_creates_record(self, drr, tmp_path):
        f = tmp_path / "config.yaml"
        f.write_text("key: value")

        asset_id = drr.register_asset(str(f))
        backup_id = drr.backup_asset(asset_id)

        assert backup_id is not None
        backups = drr.get_backups(asset_id)
        assert len(backups) == 1
        assert backups[0]["sha256"] != ""
        assert backups[0]["verified"] == 1

    def test_backup_publishes_event(self, drr, event_bus, tmp_path):
        received = []
        event_bus.subscribe(SubsystemID.DRR, lambda e: received.append(e))

        f = tmp_path / "file.txt"
        f.write_text("content")
        asset_id = drr.register_asset(str(f))
        drr.backup_asset(asset_id)

        assert any(r.event_type == EventType.BACKUP_CREATED for r in received)

    def test_backup_nonexistent_asset_returns_none(self, drr):
        result = drr.backup_asset("nonexistent-id")
        assert result is None

    def test_backup_all(self, drr, tmp_path):
        f1 = tmp_path / "a.txt"
        f1.write_text("a")
        f2 = tmp_path / "b.txt"
        f2.write_text("b")

        drr.register_asset(str(f1))
        drr.register_asset(str(f2))

        results = drr.backup_all()
        assert all(v is not None for v in results.values())
        assert len(results) == 2


class TestDrrRecoveryPoint:
    """Tests for recovery point grouping."""

    def test_create_recovery_point(self, drr, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("data")
        asset_id = drr.register_asset(str(f), protection_group="group1")
        drr.backup_asset(asset_id)

        point_id = drr.create_recovery_point("checkpoint-1", protection_group="group1")
        assert point_id

        points = drr.get_recovery_points()
        assert len(points) == 1
        assert points[0]["name"] == "checkpoint-1"


class TestDrrRestore:
    """Tests for controlled restore."""

    def test_restore_with_authorization(self, drr, tmp_path):
        f = tmp_path / "original.txt"
        f.write_text("original content")
        asset_id = drr.register_asset(str(f))
        backup_id = drr.backup_asset(asset_id)

        # Corrupt the original
        f.write_text("corrupted")

        # Restore
        auth_id = drr.authorize_restore(asset_id, backup_id)
        result = drr.restore(auth_id)

        assert result["success"] is True
        assert f.read_text() == "original content"

    def test_restore_without_authorization_fails(self, drr, tmp_path):
        f = tmp_path / "file.txt"
        f.write_text("content")
        asset_id = drr.register_asset(str(f))
        backup_id = drr.backup_asset(asset_id)

        result = drr.restore("invalid-auth-id")
        assert result["success"] is False

    def test_authorization_consumed_after_restore(self, drr, tmp_path):
        f = tmp_path / "file2.txt"
        f.write_text("data")
        asset_id = drr.register_asset(str(f))
        backup_id = drr.backup_asset(asset_id)

        auth_id = drr.authorize_restore(asset_id, backup_id)
        drr.restore(auth_id)

        # Second restore with same auth should fail (consumed)
        result = drr.restore(auth_id)
        assert result["success"] is False

    def test_restore_publishes_event(self, drr, event_bus, tmp_path):
        received = []
        event_bus.subscribe(SubsystemID.DRR, lambda e: received.append(e))

        f = tmp_path / "event.txt"
        f.write_text("data")
        asset_id = drr.register_asset(str(f))
        backup_id = drr.backup_asset(asset_id)

        auth_id = drr.authorize_restore(asset_id, backup_id)
        drr.restore(auth_id)

        assert any(r.event_type == EventType.RECOVERY_VERIFIED for r in received)


class TestDrrIntegrityVerification:
    """Tests for backup integrity checking."""

    def test_verify_all_backups(self, drr, tmp_path):
        f = tmp_path / "verify.txt"
        f.write_text("content")
        asset_id = drr.register_asset(str(f))
        drr.backup_asset(asset_id)

        results = drr.verify_all_backups()
        assert len(results) == 1
        assert list(results.values())[0] is True


class TestDrrAudit:
    """Tests for audit trail."""

    def test_audit_written_on_backup(self, drr, tmp_path):
        f = tmp_path / "audit.txt"
        f.write_text("data")
        asset_id = drr.register_asset(str(f))
        drr.backup_asset(asset_id)

        rows = drr.conn.execute("SELECT * FROM drr_audit WHERE operation='backup'").fetchall()
        assert len(rows) == 1
        assert rows[0]["outcome"] == "success"
