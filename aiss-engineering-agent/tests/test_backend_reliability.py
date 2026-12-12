from __future__ import annotations

import asyncio
import sqlite3
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from config import config
from monitor import ContinuousMonitor
from udl.subsystems.asm.engine import AttackSurfaceManagement


def test_monitor_connection_is_worker_safe(tmp_path: Path) -> None:
    monitor = ContinuousMonitor(db_path=tmp_path / "monitor.db")
    errors: list[BaseException] = []

    def query_from_worker() -> None:
        try:
            row = monitor.conn.execute("SELECT COUNT(*) AS count FROM monitor_baseline").fetchone()
            assert row["count"] == 0
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=query_from_worker)
    worker.start()
    worker.join(timeout=5)
    monitor.close()

    assert not worker.is_alive()
    assert not errors


def test_monitor_reports_readiness_and_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    monkeypatch.setattr(config, "project_root", tmp_path)
    monitor = ContinuousMonitor(db_path=tmp_path / "monitor.db")
    monitor.build_baseline()
    worker = threading.Thread(target=monitor.start, daemon=True)
    worker.start()
    try:
        assert monitor.wait_until_ready(timeout=10)
        assert monitor.healthy
    finally:
        monitor.stop()
        worker.join(timeout=5)
        monitor.close()

    assert not worker.is_alive()
    assert not monitor.healthy


def test_asm_worker_scans_repeatedly_and_reports_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asm = AttackSurfaceManagement(db_path=tmp_path / "asm.db")
    scans: list[float] = []

    def scan() -> dict[str, int]:
        scans.append(time.monotonic())
        return {"software": 0, "services": 0, "vulnerabilities": 0, "config": 0}

    monkeypatch.setattr(asm, "scan_all", scan)
    monkeypatch.setattr("udl.subsystems.asm.engine.SCAN_INTERVAL_S", 0.01)
    asm.start()
    try:
        assert asm.wait_until_ready(timeout=5)
        deadline = time.monotonic() + 2
        while len(scans) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(scans) >= 2
        assert asm.worker_error == ""
    finally:
        asm.stop()
        asm.close()

    assert not asm._scan_thread or not asm._scan_thread.is_alive()


def test_asm_worker_failure_is_visible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asm = AttackSurfaceManagement(db_path=tmp_path / "asm.db")
    monkeypatch.setattr(asm, "scan_all", lambda: (_ for _ in ()).throw(RuntimeError("scan failed")))
    asm.start()
    try:
        assert not asm.wait_until_ready(timeout=5)
        assert asm.worker_error == "scan failed"
    finally:
        asm.stop()
        asm.close()


def test_repair_route_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.routes import router
    from udl.auth import get_current_key

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    assert client.post("/api/engineering/repair/run", json={}).status_code == 401

    calls: list[dict[str, object]] = []

    class FakeOrchestrator:
        def __init__(self) -> None:
            pass

        def run_full_pipeline(self, **kwargs: object) -> dict[str, object]:
            calls.append(kwargs)
            return {"success": True, "final_state": "resolved"}

        def close(self) -> None:
            pass

    monkeypatch.setattr("orchestrator.EngineeringOrchestrator", FakeOrchestrator)
    response = client.post(
        "/api/engineering/repair/run",
        headers={"X-AISS-UDL-Key": get_current_key()},
        json={"source": "test"},
    )
    assert response.status_code == 200
    assert calls == [{"log_text": "", "changed_files": [], "test_results": {}, "source": "test"}]


def test_monitor_events_use_configured_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api import routes

    db_path = tmp_path / "custom.db"
    monitor = ContinuousMonitor(db_path=db_path)
    monitor.conn.execute(
        """INSERT INTO monitor_events (timestamp, event_type, status, details)
           VALUES (?, ?, ?, ?)""",
        ("2026-11-29T00:00:00+00:00", "baseline_built", "ok", "{}"),
    )
    monitor.conn.commit()
    monitor.close()
    monkeypatch.setattr(routes.config, "db_path", db_path)

    events = asyncio.run(routes.get_monitor_events(limit=10))
    assert len(events) == 1
    assert events[0]["event_type"] == "baseline_built"


def test_monitor_events_database_errors_are_http_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi import HTTPException

    from api import routes

    broken = tmp_path / "broken.db"
    with sqlite3.connect(broken) as conn:
        conn.execute("CREATE TABLE unrelated (id INTEGER)")
    monkeypatch.setattr(routes.config, "db_path", broken)

    with pytest.raises(HTTPException) as caught:
        asyncio.run(routes.get_monitor_events())
    assert caught.value.status_code == 500
