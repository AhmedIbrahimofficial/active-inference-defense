"""Persistent feature registry backed by SQLite.

Stores all discovered artefacts (source files, functions, classes, imports,
routes, test files, dependencies) in a local SQLite database so that scans
persist across agent restarts.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from config import config
from registry.models import (
    FeatureInventory,
)


class FeatureRegistry:
    """SQLite-backed persistent feature registry."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or config.db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    # ── Connection management ──────────────────────────────────────────

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
        return self._conn

    def _init_db(self) -> None:
        """Create tables if they don't exist."""
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                scan_duration_ms INTEGER DEFAULT 0,
                source_file_count INTEGER DEFAULT 0,
                function_count INTEGER DEFAULT 0,
                class_count INTEGER DEFAULT 0,
                route_count INTEGER DEFAULT 0,
                test_file_count INTEGER DEFAULT 0,
                dependency_count INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS source_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                language TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                line_count INTEGER NOT NULL,
                sha256 TEXT
            );

            CREATE TABLE IF NOT EXISTS functions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                language TEXT NOT NULL,
                feature_type TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                parameters TEXT,
                is_exported INTEGER DEFAULT 0,
                is_async INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS classes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                language TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                methods TEXT,
                is_exported INTEGER DEFAULT 0,
                super_class TEXT
            );

            CREATE TABLE IF NOT EXISTS imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                source_file TEXT NOT NULL,
                module TEXT NOT NULL,
                imported_names TEXT,
                import_type TEXT,
                line INTEGER
            );

            CREATE TABLE IF NOT EXISTS routes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                method TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line INTEGER,
                handler_name TEXT,
                framework TEXT
            );

            CREATE TABLE IF NOT EXISTS test_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                language TEXT NOT NULL,
                framework TEXT,
                test_names TEXT,
                line_count INTEGER
            );

            CREATE TABLE IF NOT EXISTS dependencies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                dep_type TEXT NOT NULL,
                manifest_file TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dependency_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
                source_file TEXT NOT NULL,
                target_module TEXT NOT NULL,
                line INTEGER
            );
            """
        )
        conn.commit()
        conn.close()

    # ── Write operations ────────────────────────────────────────────────

    def save_scan(self, inventory: FeatureInventory) -> int:
        """Persist a complete scan inventory to the database.

        Args:
            inventory: The FeatureInventory from a discovery scan.

        Returns:
            The scan_run_id of the created scan record.
        """
        conn = self.conn
        now_iso = inventory.scanned_at.isoformat()

        cur = conn.execute(
            """INSERT INTO scan_runs
               (scanned_at, scan_duration_ms, source_file_count,
                function_count, class_count, route_count,
                test_file_count, dependency_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                now_iso,
                inventory.scan_duration_ms,
                len(inventory.source_files),
                len(inventory.functions),
                len(inventory.classes),
                len(inventory.routes),
                len(inventory.test_files),
                len(inventory.dependencies),
            ),
        )
        scan_run_id = cur.lastrowid

        # Source files
        conn.executemany(
            """INSERT INTO source_files
               (scan_run_id, path, relative_path, language, size_bytes, line_count, sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    sf.path,
                    sf.relative_path,
                    sf.language.value,
                    sf.size_bytes,
                    sf.line_count,
                    sf.sha256,
                )
                for sf in inventory.source_files
            ],
        )

        # Functions
        conn.executemany(
            """INSERT INTO functions
               (scan_run_id, name, file_path, language, feature_type,
                start_line, end_line, parameters, is_exported, is_async)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    fn.name,
                    fn.file_path,
                    fn.language.value,
                    fn.feature_type.value,
                    fn.start_line,
                    fn.end_line,
                    json.dumps(fn.parameters),
                    int(fn.is_exported),
                    int(fn.is_async),
                )
                for fn in inventory.functions
            ],
        )

        # Classes
        conn.executemany(
            """INSERT INTO classes
               (scan_run_id, name, file_path, language, start_line, end_line,
                methods, is_exported, super_class)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    cls.name,
                    cls.file_path,
                    cls.language.value,
                    cls.start_line,
                    cls.end_line,
                    json.dumps(cls.methods),
                    int(cls.is_exported),
                    cls.super_class,
                )
                for cls in inventory.classes
            ],
        )

        # Imports
        conn.executemany(
            """INSERT INTO imports
               (scan_run_id, source_file, module, imported_names, import_type, line)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    imp.source_file,
                    imp.module,
                    json.dumps(imp.imported_names),
                    imp.import_type,
                    imp.line,
                )
                for imp in inventory.imports
            ],
        )

        # Routes
        conn.executemany(
            """INSERT INTO routes
               (scan_run_id, path, method, file_path, line, handler_name, framework)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    r.path,
                    r.method,
                    r.file_path,
                    r.line,
                    r.handler_name,
                    r.framework.value,
                )
                for r in inventory.routes
            ],
        )

        # Test files
        conn.executemany(
            """INSERT INTO test_files
               (scan_run_id, path, relative_path, language, framework, test_names, line_count)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    tf.path,
                    tf.relative_path,
                    tf.language.value,
                    tf.framework.value,
                    json.dumps(tf.test_names),
                    tf.line_count,
                )
                for tf in inventory.test_files
            ],
        )

        # Dependencies
        conn.executemany(
            """INSERT INTO dependencies
               (scan_run_id, name, version, dep_type, manifest_file)
               VALUES (?, ?, ?, ?, ?)""",
            [
                (
                    scan_run_id,
                    dep.name,
                    dep.version,
                    dep.dep_type.value,
                    dep.manifest_file,
                )
                for dep in inventory.dependencies
            ],
        )

        # Dependency edges
        conn.executemany(
            """INSERT INTO dependency_edges
               (scan_run_id, source_file, target_module, line)
               VALUES (?, ?, ?, ?)""",
            [
                (scan_run_id, e.source_file, e.target_module, e.line)
                for e in inventory.dependency_edges
            ],
        )

        conn.commit()
        return scan_run_id

    # ── Read operations ─────────────────────────────────────────────────

    def get_latest_scan_id(self) -> int | None:
        """Return the ID of the most recent scan run, or None."""
        row = self.conn.execute(
            "SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row["id"] if row else None

    def get_scan_summary(self, scan_run_id: int | None = None) -> dict[str, Any]:
        """Return summary statistics for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return {}

        row = self.conn.execute(
            "SELECT * FROM scan_runs WHERE id = ?", (scan_run_id,)
        ).fetchone()
        return dict(row) if row else {}

    def get_source_files(self, scan_run_id: int | None = None) -> list[dict[str, Any]]:
        """Return source files for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM source_files WHERE scan_run_id = ? ORDER BY relative_path",
            (scan_run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_functions(self, scan_run_id: int | None = None) -> list[dict[str, Any]]:
        """Return functions for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM functions WHERE scan_run_id = ? ORDER BY file_path, start_line",
            (scan_run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_routes(self, scan_run_id: int | None = None) -> list[dict[str, Any]]:
        """Return routes for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM routes WHERE scan_run_id = ? ORDER BY path",
            (scan_run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_test_files(self, scan_run_id: int | None = None) -> list[dict[str, Any]]:
        """Return test files for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM test_files WHERE scan_run_id = ? ORDER BY relative_path",
            (scan_run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_dependencies(self, scan_run_id: int | None = None) -> list[dict[str, Any]]:
        """Return dependencies for a scan run."""
        if scan_run_id is None:
            scan_run_id = self.get_latest_scan_id()
        if scan_run_id is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM dependencies WHERE scan_run_id = ? ORDER BY name",
            (scan_run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_all_scan_ids(self) -> list[int]:
        """Return all scan run IDs, newest first."""
        rows = self.conn.execute(
            "SELECT id FROM scan_runs ORDER BY id DESC"
        ).fetchall()
        return [r["id"] for r in rows]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
