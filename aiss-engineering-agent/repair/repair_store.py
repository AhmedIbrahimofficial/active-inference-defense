"""Module 3 — Repair Plan persistence (SQLite WAL)."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from repair.repair_models import RepairPlan, RepairStatus

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS repair_plans (
    plan_id             TEXT PRIMARY KEY,
    incident_id         TEXT NOT NULL DEFAULT '',
    root_cause_id       TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'pending',
    overall_risk_level  TEXT NOT NULL DEFAULT 'medium',
    overall_risk_score  REAL NOT NULL DEFAULT 0.5,
    requires_approval   INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    plan_json           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rp_incident ON repair_plans(incident_id);
CREATE INDEX IF NOT EXISTS idx_rp_status   ON repair_plans(status);
CREATE INDEX IF NOT EXISTS idx_rp_created  ON repair_plans(created_at);
"""


class RepairStore:
    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._conn: sqlite3.Connection | None = None
        self._init()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        return self._conn

    def _init(self) -> None:
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def save_plan(self, plan: RepairPlan) -> None:
        now = datetime.now(UTC).isoformat()
        plan.updated_at = datetime.now(UTC)
        self.conn.execute(
            """INSERT OR REPLACE INTO repair_plans
               (plan_id,incident_id,root_cause_id,status,overall_risk_level,
                overall_risk_score,requires_approval,created_at,updated_at,plan_json)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (plan.plan_id, plan.incident_id, plan.root_cause_id,
             plan.status.value, plan.overall_risk_level.value,
             plan.overall_risk_score, int(plan.requires_approval),
             plan.created_at.isoformat(), plan.updated_at.isoformat(),
             plan.model_dump_json()),
        )
        self.conn.commit()

    def get_plan(self, plan_id: str) -> RepairPlan | None:
        row = self.conn.execute(
            "SELECT plan_json FROM repair_plans WHERE plan_id=?", (plan_id,)
        ).fetchone()
        if row:
            return RepairPlan.model_validate_json(row["plan_json"])
        return None

    def get_plans_for_incident(self, incident_id: str) -> list[RepairPlan]:
        rows = self.conn.execute(
            "SELECT plan_json FROM repair_plans WHERE incident_id=? ORDER BY created_at DESC",
            (incident_id,),
        ).fetchall()
        return [RepairPlan.model_validate_json(r["plan_json"]) for r in rows]

    def update_status(self, plan_id: str, status: RepairStatus) -> None:
        self.conn.execute(
            "UPDATE repair_plans SET status=?, updated_at=? WHERE plan_id=?",
            (status.value, datetime.now(UTC).isoformat(), plan_id),
        )
        self.conn.commit()

    def get_recent_plans(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT plan_id,incident_id,status,overall_risk_level,overall_risk_score,"
            "requires_approval,created_at FROM repair_plans ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
