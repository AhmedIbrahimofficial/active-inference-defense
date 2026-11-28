"""Graph snapshot persistence for the Digital Twin (Module 1.1).

Saves and restores:
  - Component records (all Component fields)
  - Relationships (all Relationship fields)
  - File fingerprints (for ChangeTracker baseline)
  - Discovery metadata (last scan time, stats)

All writes use INSERT OR REPLACE + WAL mode.
Schema lives in the shared aiss_engineering.db.

Recovery contract:
  On restart, `load()` populates the graph and components dict so the
  service can serve queries immediately without waiting for a full rescan.
  The loaded state is tagged VerificationState.STALE — the first successful
  scan will upgrade matching components to VERIFIED.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS twin_components (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    type          TEXT NOT NULL,
    parent_id     TEXT,
    source_path   TEXT,
    line_start    INTEGER,
    line_end      INTEGER,
    language      TEXT,
    runtime_state TEXT NOT NULL DEFAULT 'unknown',
    health_state  TEXT NOT NULL DEFAULT 'unknown',
    discovery_state TEXT NOT NULL DEFAULT 'discovered',
    verification_state TEXT NOT NULL DEFAULT 'unverified',
    fingerprint   TEXT,
    last_discovered TEXT NOT NULL,
    last_observed TEXT,
    last_verified TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    evidence_json   TEXT NOT NULL DEFAULT '[]',
    saved_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS twin_relationships (
    id           TEXT PRIMARY KEY,
    source_id    TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    type         TEXT NOT NULL,
    is_verified  INTEGER NOT NULL DEFAULT 0,
    is_inferred  INTEGER NOT NULL DEFAULT 0,
    confidence   REAL NOT NULL DEFAULT 1.0,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    observed_at  TEXT NOT NULL,
    saved_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS twin_fingerprints (
    relative_path TEXT PRIMARY KEY,
    sha256        TEXT NOT NULL,
    saved_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS twin_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_twin_comp_type   ON twin_components (type);
CREATE INDEX IF NOT EXISTS idx_twin_comp_path   ON twin_components (source_path);
CREATE INDEX IF NOT EXISTS idx_twin_rel_source  ON twin_relationships (source_id);
CREATE INDEX IF NOT EXISTS idx_twin_rel_target  ON twin_relationships (target_id);
"""


class GraphPersistence:
    """Saves and loads the Digital Twin graph to/from SQLite.

    Parameters
    ----------
    db_path:
        Path to the shared aiss_engineering.db.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        if db_path is None:
            from config import config
            db_path = config.db_path
        self._db_path = db_path
        self._init_schema()

    # ── Internal ───────────────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    @staticmethod
    def _enum_value(value: Any, default: str) -> str:
        return getattr(value, "value", str(value)) if value is not None else default

    @classmethod
    def _component_row(cls, comp: Any, now: str) -> tuple[Any, ...]:
        return (
            comp.id,
            comp.name,
            cls._enum_value(comp.type, "unknown"),
            comp.parent_id,
            comp.source_path,
            comp.line_start,
            comp.line_end,
            comp.language,
            cls._enum_value(comp.runtime_state, "unknown"),
            cls._enum_value(comp.health_state, "unknown"),
            cls._enum_value(comp.discovery_state, "discovered"),
            cls._enum_value(comp.verification_state, "unverified"),
            comp.fingerprint,
            comp.last_discovered.isoformat() if comp.last_discovered else now,
            comp.last_observed.isoformat() if comp.last_observed else None,
            comp.last_verified.isoformat() if comp.last_verified else None,
            json.dumps(comp.attributes, default=str),
            json.dumps([e.model_dump(mode="json") for e in comp.evidence], default=str),
            now,
        )

    @classmethod
    def _relationship_row(cls, rel: Any, now: str) -> tuple[Any, ...]:
        if isinstance(rel, dict):
            source = rel.get("source", rel.get("source_id", ""))
            target = rel.get("target", rel.get("target_id", ""))
            rel_type = rel.get("type", "unknown")
            is_verified = rel.get("is_verified", False)
            is_inferred = rel.get("is_inferred", False)
            confidence = rel.get("confidence", 1.0)
            evidence = rel.get("evidence", [])
            observed_at = rel.get("observed_at", now)
        else:
            source = rel.source_id
            target = rel.target_id
            rel_type = rel.type
            is_verified = rel.is_verified
            is_inferred = rel.is_inferred
            confidence = rel.confidence
            evidence = rel.evidence
            observed_at = rel.observed_at
        evidence_data = [
            item.model_dump(mode="json") if hasattr(item, "model_dump") else item
            for item in evidence
        ]
        observed = observed_at.isoformat() if hasattr(observed_at, "isoformat") else str(observed_at)
        return (
            rel.get("id", "") if isinstance(rel, dict) else rel.id,
            source,
            target,
            cls._enum_value(rel_type, "unknown"),
            1 if is_verified else 0,
            1 if is_inferred else 0,
            float(confidence),
            json.dumps(evidence_data, default=str),
            observed,
            now,
        )

    # ── Save ───────────────────────────────────────────────────────────────

    def save(
        self,
        components: dict[str, Any],
        relationships: list[Any],
        fingerprints: dict[str, str],
        stats: dict[str, Any] | None = None,
    ) -> None:
        """Atomically replace the persisted graph with an authoritative snapshot."""
        now = datetime.now(UTC).isoformat()
        t0 = time.perf_counter()
        comp_rows = [self._component_row(comp, now) for comp in components.values()]
        rel_rows = [self._relationship_row(rel, now) for rel in relationships]
        fp_rows = [(path, sha, now) for path, sha in fingerprints.items()]

        with self._connect() as conn:
            conn.execute("DELETE FROM twin_relationships")
            conn.execute("DELETE FROM twin_components")
            conn.execute("DELETE FROM twin_fingerprints")
            conn.executemany(
                """INSERT INTO twin_components
                   (id, name, type, parent_id, source_path, line_start, line_end,
                    language, runtime_state, health_state, discovery_state,
                    verification_state, fingerprint, last_discovered, last_observed,
                    last_verified, attributes_json, evidence_json, saved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                comp_rows,
            )
            conn.executemany(
                """INSERT INTO twin_relationships
                   (id, source_id, target_id, type, is_verified, is_inferred,
                    confidence, evidence_json, observed_at, saved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                rel_rows,
            )
            conn.executemany(
                "INSERT INTO twin_fingerprints (relative_path, sha256, saved_at) VALUES (?,?,?)",
                fp_rows,
            )
            duration_ms = int((time.perf_counter() - t0) * 1000)
            meta = {
                "last_save": now,
                "components": str(len(components)),
                "relationships": str(len(rel_rows)),
                "fingerprints": str(len(fingerprints)),
                "save_duration_ms": str(duration_ms),
                **(stats or {}),
            }
            conn.executemany(
                "INSERT OR REPLACE INTO twin_meta (key, value) VALUES (?,?)",
                [(key, str(value)) for key, value in meta.items()],
            )

        logger.info(
            "GraphPersistence.save: %d components, %d relationships, %d fingerprints (%dms)",
            len(components), len(rel_rows), len(fingerprints), duration_ms,
        )

    def apply_patch(
        self,
        components: dict[str, Any],
        relationships: list[Any],
        removed_component_ids: list[str],
        fingerprints: dict[str, str],
        deleted_fingerprints: list[str],
        component_count: int,
        relationship_count: int,
    ) -> None:
        """Persist one incremental graph mutation in a single transaction."""
        now = datetime.now(UTC).isoformat()
        touched = set(components) | set(removed_component_ids)
        comp_rows = [self._component_row(comp, now) for comp in components.values()]
        rel_rows = []
        for rel in relationships:
            source = rel.get("source", rel.get("source_id", "")) if isinstance(rel, dict) else rel.source_id
            target = rel.get("target", rel.get("target_id", "")) if isinstance(rel, dict) else rel.target_id
            if source in touched or target in touched:
                rel_rows.append(self._relationship_row(rel, now))

        with self._connect() as conn:
            conn.executemany(
                "DELETE FROM twin_relationships WHERE source_id = ? OR target_id = ?",
                [(component_id, component_id) for component_id in touched],
            )
            conn.executemany(
                "DELETE FROM twin_components WHERE id = ?",
                [(component_id,) for component_id in removed_component_ids],
            )
            conn.executemany(
                """INSERT OR REPLACE INTO twin_components
                   (id, name, type, parent_id, source_path, line_start, line_end,
                    language, runtime_state, health_state, discovery_state,
                    verification_state, fingerprint, last_discovered, last_observed,
                    last_verified, attributes_json, evidence_json, saved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                comp_rows,
            )
            conn.executemany(
                """INSERT OR REPLACE INTO twin_relationships
                   (id, source_id, target_id, type, is_verified, is_inferred,
                    confidence, evidence_json, observed_at, saved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                rel_rows,
            )
            conn.executemany(
                "DELETE FROM twin_fingerprints WHERE relative_path = ?",
                [(path,) for path in deleted_fingerprints],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO twin_fingerprints (relative_path, sha256, saved_at) VALUES (?,?,?)",
                [(path, sha, now) for path, sha in fingerprints.items()],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO twin_meta (key, value) VALUES (?,?)",
                [
                    ("last_save", now),
                    ("components", str(component_count)),
                    ("relationships", str(relationship_count)),
                ],
            )

    # ── Load ───────────────────────────────────────────────────────────────

    def load(self) -> dict[str, Any]:
        """Load the persisted graph state.

        Returns a dict with keys:
          - ``components``      dict[str, Component]
          - ``relationships``   list of edge-data dicts
          - ``fingerprints``    dict[str, str]
          - ``meta``            dict[str, str]
          - ``loaded``          bool (False if no data exists)
        """
        result: dict[str, Any] = {
            "components": {},
            "relationships": [],
            "fingerprints": {},
            "meta": {},
            "loaded": False,
        }

        try:
            with self._connect() as conn:
                # Meta
                meta_rows = conn.execute("SELECT key, value FROM twin_meta").fetchall()
                result["meta"] = {r["key"]: r["value"] for r in meta_rows}

                # Components
                comp_rows = conn.execute("SELECT * FROM twin_components").fetchall()
                if not comp_rows:
                    return result

                from digital_twin.models import (
                    Component, ComponentType, DiscoveryState,
                    Evidence, HealthState, RuntimeState, VerificationState,
                )
                components: dict[str, Any] = {}
                for row in comp_rows:
                    try:
                        attrs = json.loads(row["attributes_json"] or "{}")
                        evidence_raw = json.loads(row["evidence_json"] or "[]")
                        evidence = []
                        for e in evidence_raw:
                            try:
                                evidence.append(Evidence(**e))
                            except Exception:
                                pass

                        comp = Component(
                            id=row["id"],
                            name=row["name"],
                            type=ComponentType(row["type"]),
                            parent_id=row["parent_id"],
                            source_path=row["source_path"],
                            line_start=row["line_start"],
                            line_end=row["line_end"],
                            language=row["language"],
                            runtime_state=RuntimeState(row["runtime_state"] or "unknown"),
                            health_state=HealthState(row["health_state"] or "unknown"),
                            discovery_state=DiscoveryState(row["discovery_state"] or "discovered"),
                            # Loaded state is STALE — next scan will verify
                            verification_state=VerificationState.STALE,
                            fingerprint=row["fingerprint"],
                            last_discovered=(
                                datetime.fromisoformat(row["last_discovered"])
                                if row["last_discovered"] else datetime.now(UTC)
                            ),
                            last_observed=(
                                datetime.fromisoformat(row["last_observed"])
                                if row["last_observed"] else None
                            ),
                            last_verified=(
                                datetime.fromisoformat(row["last_verified"])
                                if row["last_verified"] else None
                            ),
                            attributes=attrs,
                            evidence=evidence,
                        )
                        components[comp.id] = comp
                    except Exception as exc:
                        logger.debug("GraphPersistence.load: skip component: %s", exc)

                result["components"] = components

                # Relationships
                rel_rows = conn.execute("SELECT * FROM twin_relationships").fetchall()
                for row in rel_rows:
                    rel = dict(row)
                    try:
                        rel["evidence"] = [
                            Evidence(**item)
                            for item in json.loads(row["evidence_json"] or "[]")
                        ]
                    except (json.JSONDecodeError, TypeError):
                        rel["evidence"] = []
                    result["relationships"].append(rel)

                # Fingerprints
                fp_rows = conn.execute("SELECT relative_path, sha256 FROM twin_fingerprints").fetchall()
                result["fingerprints"] = {r["relative_path"]: r["sha256"] for r in fp_rows}

                result["loaded"] = True
                logger.info(
                    "GraphPersistence.load: %d components, %d relationships, %d fingerprints",
                    len(components), len(result["relationships"]), len(result["fingerprints"]),
                )
        except Exception as exc:
            logger.warning("GraphPersistence.load failed: %s", exc)

        return result

    # ── Incremental save ───────────────────────────────────────────────────

    def save_component(self, comp: Any) -> None:
        """Upsert a single component without resetting observation timestamps."""
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO twin_components
                   (id, name, type, parent_id, source_path, line_start, line_end,
                    language, runtime_state, health_state, discovery_state,
                    verification_state, fingerprint, last_discovered, last_observed,
                    last_verified, attributes_json, evidence_json, saved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                self._component_row(comp, now),
            )

    def delete_component(self, component_id: str) -> None:
        """Remove a component and every relationship incident to it."""
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM twin_relationships WHERE source_id = ? OR target_id = ?",
                (component_id, component_id),
            )
            conn.execute("DELETE FROM twin_components WHERE id = ?", (component_id,))

    def save_fingerprints(self, fingerprints: dict[str, str]) -> None:
        """Upsert fingerprints dict (after incremental scan)."""
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO twin_fingerprints (relative_path, sha256, saved_at) VALUES (?,?,?)",
                [(rp, sha, now) for rp, sha in fingerprints.items()],
            )

    def delete_fingerprints(self, relative_paths: list[str]) -> None:
        """Remove fingerprints for files deleted or rejected by a patch."""
        with self._connect() as conn:
            conn.executemany(
                "DELETE FROM twin_fingerprints WHERE relative_path = ?",
                [(path,) for path in relative_paths],
            )

    def get_meta(self) -> dict[str, str]:
        """Return all metadata key-value pairs."""
        try:
            with self._connect() as conn:
                rows = conn.execute("SELECT key, value FROM twin_meta").fetchall()
                return {r["key"]: r["value"] for r in rows}
        except Exception:
            return {}

    def clear(self) -> None:
        """Wipe all persisted twin data (for testing)."""
        with self._connect() as conn:
            conn.executescript("""
                DELETE FROM twin_components;
                DELETE FROM twin_relationships;
                DELETE FROM twin_fingerprints;
                DELETE FROM twin_meta;
            """)
