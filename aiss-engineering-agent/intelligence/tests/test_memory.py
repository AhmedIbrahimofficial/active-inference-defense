"""Tests for IntelligenceMemory — persistence and restart recovery."""

from __future__ import annotations

import pytest

from intelligence.memory.intelligence_memory import IntelligenceMemory
from intelligence.memory.memory_repository import MemoryRepository


class TestMemoryRepository:
    def test_creates_tables(self, tmp_db):
        repo = MemoryRepository(db_path=tmp_db)
        import sqlite3
        conn = sqlite3.connect(str(tmp_db))
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        conn.close()
        repo.close()
        assert "intel_executions" in tables
        assert "intel_context_snapshots" in tables
        assert "intel_reasoning_traces" in tables
        assert "intel_hypotheses" in tables

    def test_does_not_destroy_phase_a_tables(self, tmp_db):
        """Phase A tables created separately must survive intel_ init."""
        import sqlite3
        # Create a Phase A table manually
        conn = sqlite3.connect(str(tmp_db))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS memory_events "
            "(id INTEGER PRIMARY KEY, event_type TEXT, timestamp TEXT, data TEXT)"
        )
        conn.execute(
            "INSERT INTO memory_events (event_type, timestamp, data) VALUES (?, ?, ?)",
            ("scan_complete", "2026-01-01T00:00:00", '{}'),
        )
        conn.commit()
        conn.close()

        # Init intel_ tables
        repo = MemoryRepository(db_path=tmp_db)
        repo.close()

        # Verify Phase A table is intact
        conn = sqlite3.connect(str(tmp_db))
        count = conn.execute("SELECT COUNT(*) FROM memory_events").fetchone()[0]
        conn.close()
        assert count == 1

    def test_save_and_retrieve_execution(self, tmp_db):
        repo = MemoryRepository(db_path=tmp_db)
        op_id = "test-op-001"
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        repo.save_execution(
            operation_id=op_id,
            operation_type="analyze",
            status="success",
            confidence=0.82,
            confidence_band="HIGH",
            top_hypothesis_id="H:runtime_failure",
            top_hypothesis_claim="A runtime failure occurred",
            evidence_count=5,
            has_contradictions=False,
            total_duration_ms=320,
            peak_memory_kb=48,
            started_at=now,
            completed_at=now,
        )
        retrieved = repo.get_execution(op_id)
        assert retrieved is not None
        assert retrieved["confidence"] == pytest.approx(0.82)
        assert retrieved["confidence_band"] == "HIGH"
        repo.close()

    def test_save_and_retrieve_context_snapshot(self, tmp_db):
        repo = MemoryRepository(db_path=tmp_db)
        op_id = "test-op-002"
        snapshot = {"files": 10, "functions": 42}
        repo.save_context_snapshot(op_id, snapshot)
        retrieved = repo.get_context_snapshot(op_id)
        assert retrieved is not None
        assert retrieved["files"] == 10
        repo.close()

    def test_save_and_retrieve_reasoning_trace(self, tmp_db):
        repo = MemoryRepository(db_path=tmp_db)
        op_id = "test-op-003"
        trace = ["Step 1: Prior = 0.5", "Step 2: LR = 2.3", "Step 3: Posterior = 0.70"]
        repo.save_reasoning_trace(op_id, trace)
        retrieved = repo.get_reasoning_trace(op_id)
        assert retrieved == trace
        repo.close()

    def test_save_and_retrieve_hypotheses(self, tmp_db):
        repo = MemoryRepository(db_path=tmp_db)
        op_id = "test-op-004"
        hyps = [
            {"hypothesis_id": "H:failure", "claim": "failure", "prior": 0.6,
             "posterior": 0.82, "status": "supported", "evidence_count": 3,
             "contradiction_count": 0},
        ]
        repo.save_hypotheses(op_id, hyps)
        retrieved = repo.get_hypotheses(op_id)
        assert len(retrieved) == 1
        assert retrieved[0]["hypothesis_id"] == "H:failure"
        repo.close()


class TestIntelligenceMemory:
    def test_save_execution_returns_id(self, tmp_db):
        mem = IntelligenceMemory(db_path=tmp_db)
        row_id = mem.save_execution(
            operation_id="op-abc",
            operation_type="analyze",
            context_summary={"files": 5},
            reasoning_result={
                "hypotheses": [{"hypothesis_id": "H:test", "claim": "test",
                                 "prior": 0.5, "posterior": 0.75,
                                 "status": "supported", "evidence_count": 3,
                                 "contradiction_count": 0}],
                "evidence_count": 3,
                "has_contradictions": False,
                "trace": ["step 1", "step 2"],
            },
            scored_result={"confidence": 0.75, "band": "HIGH"},
        )
        assert row_id is not None
        mem.close()

    def test_restart_recovery(self, tmp_db):
        """Persisted data must survive close/reopen."""
        mem1 = IntelligenceMemory(db_path=tmp_db)
        mem1.save_execution(
            operation_id="persistent-op",
            operation_type="analyze",
            context_summary={},
            reasoning_result={"hypotheses": [], "evidence_count": 2,
                               "has_contradictions": False, "trace": []},
            scored_result={"confidence": 0.6, "band": "MEDIUM"},
        )
        mem1.close()

        # Re-open
        mem2 = IntelligenceMemory(db_path=tmp_db)
        exec_data = mem2.get_execution("persistent-op")
        assert exec_data is not None
        mem2.close()

    def test_get_recent_executions(self, tmp_db):
        mem = IntelligenceMemory(db_path=tmp_db)
        for i in range(5):
            mem.save_execution(
                operation_id=f"op-{i}",
                operation_type="analyze",
                context_summary={},
                reasoning_result={"hypotheses": [], "evidence_count": 0,
                                   "has_contradictions": False, "trace": []},
                scored_result={"confidence": 0.5, "band": "INSUFFICIENT"},
            )
        results = mem.get_recent_executions(limit=3)
        assert len(results) == 3
        mem.close()
