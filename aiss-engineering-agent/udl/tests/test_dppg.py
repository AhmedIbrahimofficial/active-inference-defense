"""Tests for DPPG — Data Protection & Privacy Guard.

Verifies: file classification, integrity checking, access recording,
exposure finding emission, event publishing.
"""

from __future__ import annotations

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID


class TestDppgClassification:
    """Tests for data classification rules."""

    def test_classifies_secret_by_extension(self, dppg, tmp_path):
        f = tmp_path / "secret.env"
        f.write_text("API_KEY=abc123")
        asset = dppg.inventory_file(str(f))
        assert asset.classification == "secret"

    def test_classifies_secret_by_content(self, dppg, tmp_path):
        f = tmp_path / "config.txt"
        f.write_text("password=hunter2")
        asset = dppg.inventory_file(str(f))
        assert asset.classification == "secret"

    def test_classifies_confidential_by_extension(self, dppg, tmp_path):
        f = tmp_path / "data.db"
        f.write_text("database content")
        asset = dppg.inventory_file(str(f))
        assert asset.classification == "confidential"

    def test_default_classification_is_internal(self, dppg, tmp_path):
        f = tmp_path / "readme.md"
        f.write_text("This is a readme file.")
        asset = dppg.inventory_file(str(f))
        assert asset.classification == "internal"


class TestDppgIntegrity:
    """Tests for file integrity checking."""

    def test_integrity_mismatch_detected(self, dppg, event_bus, tmp_path):
        f = tmp_path / "important.txt"
        f.write_text("original content")
        dppg.inventory_file(str(f))

        # Modify the file
        f.write_text("modified content")

        received = []
        event_bus.subscribe(SubsystemID.DPPG, lambda e: received.append(e))

        dppg.inventory_file(str(f))  # Re-scan detects mismatch

        assert any(r.event_type == EventType.INTEGRITY_MISMATCH for r in received)

    def test_unchanged_file_no_mismatch(self, dppg, event_bus, tmp_path):
        f = tmp_path / "stable.txt"
        f.write_text("stable content")
        dppg.inventory_file(str(f))

        received = []
        event_bus.subscribe(SubsystemID.DPPG, lambda e: received.append(e))

        dppg.inventory_file(str(f))  # Same content

        assert not any(r.event_type == EventType.INTEGRITY_MISMATCH for r in received)


class TestDppgAccessRecording:
    """Tests for data access event recording."""

    def test_access_recorded_for_known_asset(self, dppg, tmp_path):
        f = tmp_path / "data.db"
        f.write_text("content")
        dppg.inventory_file(str(f))

        dppg.record_access(str(f), access_type="read", process_name="app", identity="user")

        rows = dppg.conn.execute("SELECT * FROM dppg_access_events").fetchall()
        assert len(rows) == 1
        assert rows[0]["access_type"] == "read"

    def test_access_not_recorded_for_unknown_asset(self, dppg):
        dppg.record_access("/nonexistent/path", access_type="read")
        rows = dppg.conn.execute("SELECT * FROM dppg_access_events").fetchall()
        assert len(rows) == 0

    def test_unauthorized_access_to_secret_emits_finding(self, dppg, event_bus, tmp_path):
        f = tmp_path / "secret.env"
        f.write_text("API_KEY=abc123")
        dppg.inventory_file(str(f))

        received = []
        event_bus.subscribe(SubsystemID.DPPG, lambda e: received.append(e))

        dppg.record_access(str(f), access_type="write", process_name="malware",
                          identity="attacker", authorized=False)

        assert any(r.event_type == EventType.EXPOSURE_FINDING for r in received)
        rows = dppg.conn.execute("SELECT * FROM dppg_exposure_findings").fetchall()
        assert len(rows) == 1


class TestDppgQuery:
    """Tests for asset querying."""

    def test_get_assets_filtered_by_classification(self, dppg, tmp_path):
        (tmp_path / "a.env").write_text("KEY=val")
        (tmp_path / "b.txt").write_text("normal content")
        dppg.inventory_file(str(tmp_path / "a.env"))
        dppg.inventory_file(str(tmp_path / "b.txt"))

        secrets = dppg.get_assets(classification="secret")
        assert len(secrets) == 1
        assert secrets[0]["path"].endswith("a.env")
