from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from intelligence.config.intelligence_config import IntelligenceConfig
from provisioning.provisioner import (
    REQUIRED_SCHEMAS,
    DatabaseProvisioner,
    ProvisioningError,
)


def _required_tables() -> set[str]:
    return {table for tables in REQUIRED_SCHEMAS.values() for table in tables}


def test_fresh_database_provisioning_and_idempotency(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "aiss.db"
    first = DatabaseProvisioner(path).provision()
    assert first.ready, first.errors
    assert first.created
    assert first.journal_mode == "wal"
    assert first.quick_check == "ok"
    assert not first.warnings
    assert set(first.schemas) == set(REQUIRED_SCHEMAS)

    second = DatabaseProvisioner(path).provision()
    assert second.ready, second.errors
    assert not second.created
    assert not second.backup_path


def test_existing_database_is_backed_up_and_preserved(tmp_path: Path) -> None:
    path = tmp_path / "aiss.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE customer_records (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO customer_records(value) VALUES ('keep-me')")

    report = DatabaseProvisioner(path).provision()
    assert report.ready, report.errors
    assert report.existed
    assert not report.created
    assert report.backup_path
    backup = Path(report.backup_path)
    assert backup.is_file()

    with sqlite3.connect(backup) as conn:
        assert conn.execute("SELECT value FROM customer_records").fetchone()[0] == "keep-me"
        assert "obs_logs" not in {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT value FROM customer_records").fetchone()[0] == "keep-me"
        present = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert _required_tables() <= present


def test_non_sqlite_file_is_rejected_without_modification(tmp_path: Path) -> None:
    path = tmp_path / "aiss.db"
    content = b"customer data that must not be replaced"
    path.write_bytes(content)
    with pytest.raises(ProvisioningError, match="not a SQLite database"):
        DatabaseProvisioner(path).provision()
    assert path.read_bytes() == content
    assert list(path.parent.iterdir()) == [path]


def test_corrupt_database_is_rejected_without_modification(tmp_path: Path) -> None:
    path = tmp_path / "aiss.db"
    content = b"SQLite format 3\x00" + b"broken" * 40
    path.write_bytes(content)
    with pytest.raises(ProvisioningError, match="quick_check"):
        DatabaseProvisioner(path).provision()
    assert path.read_bytes() == content
    assert not (path.parent / "backups").exists()


def test_incompatible_required_columns_are_rejected_without_modification(tmp_path: Path) -> None:
    path = tmp_path / "aiss.db"
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE obs_logs (seq INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()
    before = path.read_bytes()

    status = DatabaseProvisioner(path).status()
    assert not status.ready
    assert status.schemas["observability"]["missing_columns"]["obs_logs"]
    with pytest.raises(ProvisioningError, match="incompatible required columns"):
        DatabaseProvisioner(path).provision()
    assert path.read_bytes() == before
    assert not (path.parent / "backups").exists()


def test_status_is_read_only_and_reports_missing_database(tmp_path: Path) -> None:
    path = tmp_path / "aiss.db"
    missing = DatabaseProvisioner(path).status()
    assert not missing.ready
    assert not missing.existed
    assert not path.exists()

    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE customer_records (id INTEGER)")
    before = path.stat().st_mtime_ns
    status = DatabaseProvisioner(path).status()
    assert not status.ready
    assert status.existed
    assert status.quick_check == "ok"
    assert status.schemas["observability"]["missing"]
    assert path.stat().st_mtime_ns == before


def test_intelligence_config_honors_configured_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "configured.db"
    monkeypatch.setenv("AISS_DB_PATH", str(target))
    assert IntelligenceConfig().db_path == target
