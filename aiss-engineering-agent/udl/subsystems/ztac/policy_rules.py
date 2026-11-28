"""ZTAC Policy Rules Engine — Phase 6 deepening.

Extends the base PolicyStore evaluation with ZTAC-specific access rules
that consider rich process context (identity, executable path, parent process,
username) in addition to basic resource protection.

Rule types:
  - IDENTITY_RULE: allow/deny specific identities (usernames)
  - PROCESS_RULE: allow/deny specific executable names or paths
  - HASH_RULE: require specific executable hash (integrity enforcement)
  - PARENT_RULE: restrict by parent process name
  - TIME_RULE: restrict by time window (placeholder — not enforced yet)

Rules are evaluated in priority order (highest priority first).
If no rule matches, the default from PolicyStore applies (allow for
unprotected resources, deny for protected resources without a matching rule).
"""

from __future__ import annotations

import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ztac_policy_rules (
    rule_id       TEXT PRIMARY KEY,
    resource_path TEXT NOT NULL DEFAULT '',   -- empty = applies to all resources
    rule_type     TEXT NOT NULL,              -- identity, process, hash, parent
    rule_action   TEXT NOT NULL DEFAULT 'deny',  -- allow, deny
    match_value   TEXT NOT NULL DEFAULT '',   -- value to match against
    priority      INTEGER NOT NULL DEFAULT 50,  -- 0 = highest, 100 = lowest
    description   TEXT NOT NULL DEFAULT '',
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_zpr2_resource ON ztac_policy_rules(resource_path);
CREATE INDEX IF NOT EXISTS idx_zpr2_enabled ON ztac_policy_rules(enabled);
"""

RULE_TYPES = frozenset({"identity", "process", "hash", "parent"})
RULE_ACTIONS = frozenset({"allow", "deny"})


class ZTACRuleEngine:
    """Context-aware rule evaluation for ZTAC access decisions.

    Evaluates rich process context against configured rules, returning
    an optional override for the PolicyStore decision.

    Usage:
        engine = ZTACRuleEngine(db_path)
        result = engine.evaluate(
            resource_path="/etc/passwd",
            identity="bob",
            process_name="curl",
            exe_path="/usr/bin/curl",
            exe_hash="abc123",
            parent_name="bash",
        )
        # result: "allow", "deny", or None (no matching rule — use PolicyStore)
    """

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = None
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

    def add_rule(
        self,
        rule_type: str,
        rule_action: str,
        match_value: str,
        resource_path: str = "",
        priority: int = 50,
        description: str = "",
    ) -> str:
        """Add a new access control rule. Returns rule_id."""
        if rule_type not in RULE_TYPES:
            raise ValueError(f"Invalid rule_type: {rule_type}. Must be one of {sorted(RULE_TYPES)}")
        if rule_action not in RULE_ACTIONS:
            raise ValueError(f"Invalid rule_action: {rule_action}. Must be allow or deny")

        rule_id = str(uuid.uuid4())[:16]
        self.conn.execute(
            """INSERT INTO ztac_policy_rules
               (rule_id, resource_path, rule_type, rule_action, match_value,
                priority, description, enabled, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (rule_id, resource_path, rule_type, rule_action, match_value,
             priority, description, 1, datetime.now(UTC).isoformat()),
        )
        self.conn.commit()
        logger.debug(
            "ZTAC rules: added %s rule (%s %s, resource='%s')",
            rule_type, rule_action, match_value, resource_path or "*",
        )
        return rule_id

    def evaluate(
        self,
        resource_path: str,
        identity: str = "",
        process_name: str = "",
        exe_path: str = "",
        exe_hash: str = "",
        parent_name: str = "",
    ) -> str | None:
        """Evaluate access context against configured rules.

        Returns "allow", "deny", or None (no matching rule — defer to PolicyStore).
        Rules are evaluated by priority (lower number = higher priority).
        First matching rule wins.
        """
        # Load rules: resource-specific first, then wildcard rules
        rows = self.conn.execute(
            """SELECT * FROM ztac_policy_rules
               WHERE enabled=1
               AND (resource_path='' OR resource_path=?)
               ORDER BY priority ASC, created_at ASC""",
            (resource_path,),
        ).fetchall()

        for row in rows:
            rule_type = row["rule_type"]
            match_value = row["match_value"].lower()
            action = row["rule_action"]

            matched = False
            if rule_type == "identity" and identity:
                matched = identity.lower() == match_value or match_value == "*"
            elif rule_type == "process" and process_name:
                # Support wildcard suffix: "curl*" matches "curl", "curl.exe"
                if match_value.endswith("*"):
                    matched = process_name.lower().startswith(match_value[:-1])
                else:
                    matched = process_name.lower() == match_value
            elif rule_type == "hash" and exe_hash:
                matched = exe_hash.lower().startswith(match_value.lower())
            elif rule_type == "parent" and parent_name:
                matched = parent_name.lower() == match_value or match_value == "*"

            if matched:
                logger.debug(
                    "ZTAC rules: rule_type=%s match='%s' → %s for resource='%s'",
                    rule_type, match_value, action, resource_path,
                )
                return action

        return None  # No matching rule

    def get_rules(self, resource_path: str = "", enabled_only: bool = True) -> list[dict[str, Any]]:
        """List configured rules, optionally filtered by resource_path."""
        clauses = []
        params: list[Any] = []
        if enabled_only:
            clauses.append("enabled=1")
        if resource_path:
            clauses.append("resource_path=?")
            params.append(resource_path)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM ztac_policy_rules {where} ORDER BY priority ASC",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def disable_rule(self, rule_id: str) -> None:
        self.conn.execute(
            "UPDATE ztac_policy_rules SET enabled=0 WHERE rule_id=?",
            (rule_id,),
        )
        self.conn.commit()

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
