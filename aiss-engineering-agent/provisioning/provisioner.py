"""Automated, non-destructive provisioning for AISS SQLite storage."""

from __future__ import annotations

import os
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from config import config


REQUIRED_SCHEMAS: dict[str, tuple[str, ...]] = {
    "engineering": ("scan_runs", "memory_events", "health_snapshots"),
    "orchestrator": ("engineering_incidents", "incident_stages"),
    "repair": ("repair_plans", "generated_patches", "repair_snapshots", "error_signatures", "repair_outcomes"),
    "policy": ("policy_audit", "approval_requests"),
    "digital_twin": ("twin_components", "twin_relationships", "twin_events"),
    "monitor": ("monitor_baseline", "monitor_events", "monitor_pending"),
    "heartbeat": ("heartbeat_log", "heartbeat_state"),
    "udl": (
        "udl_events", "udl_incidents", "udl_policy_audit", "udl_permissions",
        "ztac_protected_resources", "etd_process_observations", "dppg_data_assets",
        "ndi_connections", "isp_sessions", "asm_software_inventory",
        "atae_normalized_events", "tce_incidents", "drr_assets",
    ),
    "intelligence": (
        "intel_executions", "intel_evidence", "intel_reasoning_traces",
        "em_records", "intel_knowledge_snapshots", "intel_feedback",
        "runtime_events", "runtime_snapshots",
    ),
    "observability": (
        "obs_logs", "obs_metrics", "obs_spans", "obs_events",
        "obs_subscribers", "obs_deliveries", "obs_health", "obs_archives",
    ),
}


REQUIRED_COLUMNS: dict[str, tuple[str, ...]] = {
    "scan_runs": ("id", "scanned_at"),
    "memory_events": ("id", "event_type", "timestamp", "data"),
    "health_snapshots": ("id", "timestamp", "report_json"),
    "engineering_incidents": ("incident_id", "state", "description", "source", "created_at", "updated_at", "plan_id", "patch_id", "snapshot_id", "approval_id", "metadata"),
    "incident_stages": ("id", "incident_id", "stage_name", "status", "input_refs", "output_refs", "error_details", "metadata"),
    "repair_plans": ("plan_id", "incident_id", "root_cause_id", "status", "overall_risk_level", "overall_risk_score", "requires_approval", "created_at", "updated_at", "plan_json"),
    "generated_patches": ("patch_id", "plan_id", "status", "created_at", "patch_json"),
    "repair_snapshots": ("snapshot_id", "repair_id", "plan_id", "patch_id", "git_state", "status", "created_at", "rollback_reason", "verification_passed", "verification_details", "file_snapshots"),
    "error_signatures": ("signature_id", "signature_hash", "error_type", "error_message_pattern", "first_seen", "last_seen", "occurrence_count", "affected_files", "related_incidents"),
    "repair_outcomes": ("outcome_id", "plan_id", "incident_id", "strategy_type", "error_signature", "affected_files", "patch_id", "validation_verdict", "outcome", "confidence_before", "confidence_after", "rolled_back", "rollback_reason", "recorded_at", "notes"),
    "policy_audit": ("audit_id", "plan_id", "operation", "decision", "violations", "affected_files", "risk_score", "actor", "recorded_at", "metadata"),
    "approval_requests": ("approval_id", "plan_id", "incident_id", "operation", "reason", "risk_explanation", "affected_resources", "approver_identity", "status", "requested_at", "resolution_note"),
    "twin_components": ("id", "name", "type", "runtime_state", "health_state", "discovery_state", "verification_state", "last_discovered", "attributes_json", "evidence_json", "saved_at"),
    "twin_relationships": ("id", "source_id", "target_id", "type", "is_verified", "is_inferred", "confidence", "evidence_json", "observed_at", "saved_at"),
    "twin_events": ("id", "event_type", "severity", "description", "timestamp", "evidence_json", "metadata_json"),
    "monitor_baseline": ("path", "relative_path", "sha256", "language", "last_scanned"),
    "monitor_events": ("id", "timestamp", "event_type"),
    "monitor_pending": ("id", "timestamp", "path", "change_type"),
    "heartbeat_log": ("id", "timestamp", "overall_status", "components_json", "missed_json", "errors_json"),
    "heartbeat_state": ("component",),
    "udl_events": ("event_id", "source_subsystem", "event_type", "severity", "timestamp", "payload", "correlation_id", "schema_version", "delivered", "created_at"),
    "udl_incidents": ("incident_id", "state", "severity", "description", "source_subsystem", "correlation_id", "created_at", "updated_at", "metadata"),
    "udl_policy_audit": ("audit_id", "subsystem", "action_type", "decision", "target", "reason", "risk_level", "actor", "recorded_at", "metadata"),
    "udl_permissions": ("subsystem", "permission_level", "updated_at"),
    "ztac_protected_resources": ("resource_id", "path", "resource_type", "sensitivity", "registered_at", "metadata"),
    "etd_process_observations": ("obs_id", "pid", "name", "exe_path", "exe_hash", "username", "observed_at"),
    "dppg_data_assets": ("asset_id", "path", "classification", "sha256", "last_scanned", "recovery_ref", "metadata"),
    "ndi_connections": ("obs_id", "local_addr", "remote_addr", "status", "protocol", "process_name", "observed_at"),
    "isp_sessions": ("session_id", "identity", "token_ref", "created_at", "expires_at", "active", "last_activity"),
    "asm_software_inventory": ("entry_id", "name", "version", "source", "install_date", "last_scanned"),
    "atae_normalized_events": ("event_id", "source", "event_type", "severity", "timestamp", "payload", "correlation_id"),
    "tce_incidents": ("incident_id", "state", "severity", "description", "source", "hypothesis_id", "created_at", "updated_at", "metadata"),
    "drr_assets": ("asset_id", "path", "protection_group", "registered_at"),
    "intel_executions": ("id", "operation_id", "operation_type", "started_at", "completed_at", "status"),
    "intel_evidence": ("id", "operation_id", "evidence_id"),
    "intel_reasoning_traces": ("id", "operation_id", "timestamp", "trace_json"),
    "em_records": ("memory_id", "category", "description", "created_at", "updated_at"),
    "intel_knowledge_snapshots": ("id", "operation_id", "timestamp", "snapshot_json"),
    "intel_feedback": ("id", "feedback_id", "operation_id", "polarity", "timestamp"),
    "runtime_events": ("event_id", "timestamp", "received_at", "category", "severity", "freshness", "source", "component_id", "service_name", "message", "error_signature", "traceback", "error_type", "trace_id", "causal_group_id", "related_file", "related_function", "code_entity_id", "code_mapping_confidence", "reliability", "confidence", "source_ref", "raw_text", "extra"),
    "runtime_snapshots": ("snapshot_id", "taken_at", "freshness", "data"),
    "obs_logs": ("seq", "log_id", "timestamp", "component_id", "component_name", "event_id", "severity", "operation_id", "trace_id", "span_id", "event_type", "message", "error_details", "context_json", "source_ref", "subsystem_refs_json", "metadata_json"),
    "obs_metrics": ("seq", "metric_id", "timestamp", "name", "value", "unit", "component_id", "metric_type", "labels_json", "source_ref"),
    "obs_spans": ("span_id", "trace_id", "parent_span_id", "operation_id", "component_id", "name", "kind", "start_time", "end_time", "duration_ms", "status", "error", "attributes_json"),
    "obs_events": ("seq", "event_id", "timestamp", "received_at", "source", "event_type", "severity", "correlation_id", "trace_id", "operation_id", "component_id", "payload_json", "source_ref", "schema_version"),
    "obs_subscribers": ("name", "event_types_json", "durable", "active", "created_at"),
    "obs_deliveries": ("seq", "event_id", "subscriber_name", "status", "attempts", "available_at", "last_error", "created_at"),
    "obs_health": ("seq", "component", "status", "checked_at", "details_json"),
    "obs_archives": ("archive_id", "file_path", "source_start_seq", "source_end_seq", "record_count", "size_bytes", "created_at"),
}


class ProvisioningError(RuntimeError):
    pass


@dataclass
class ProvisioningReport:
    path: str
    engine: str = "sqlite"
    existed: bool = False
    ready: bool = False
    created: bool = False
    backup_path: str = ""
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    schemas: dict[str, dict[str, Any]] = field(default_factory=dict)
    table_count: int = 0
    database_bytes: int = 0
    journal_mode: str = ""
    quick_check: str = ""
    checked_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DatabaseProvisioner:
    """Initializes existing AISS schemas without replacing customer data."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path or config.db_path).expanduser().resolve()

    def status(self) -> ProvisioningReport:
        report = ProvisioningReport(path=str(self.db_path), existed=self.db_path.exists())
        if not self.db_path.is_file():
            report.errors.append("Database file does not exist")
            return report
        try:
            with self._connect(read_only=True) as conn:
                report.journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])
                report.table_count = self._table_count(conn)
                incompatible = self._incompatible_tables(conn)
                report.schemas = self._schema_status(conn, incompatible)
                report.quick_check = "; ".join(str(row[0]) for row in conn.execute("PRAGMA quick_check"))
                report.database_bytes = self.db_path.stat().st_size
                missing = [table for tables in report.schemas.values() for table in tables["missing"]]
                report.ready = not missing and not incompatible and report.quick_check == "ok"
                if missing:
                    report.warnings.append(f"Missing {len(missing)} required table(s)")
                if incompatible:
                    report.warnings.append(f"Incompatible required columns in {len(incompatible)} table(s)")
        except Exception as exc:
            report.errors.append(str(exc))
        return report

    def provision(self, *, backup_existing: bool = True) -> ProvisioningReport:
        report = ProvisioningReport(path=str(self.db_path), existed=self.db_path.exists())
        self._validate_target()
        if self.db_path.exists():
            try:
                with self._connect(read_only=True) as conn:
                    if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                        raise ProvisioningError("Existing database failed PRAGMA quick_check; no changes were made")
                    missing = self._missing_tables(conn)
                    incompatible = self._incompatible_tables(conn)
                    journal = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            except ProvisioningError:
                raise
            except sqlite3.DatabaseError as exc:
                raise ProvisioningError(
                    f"Existing database failed PRAGMA quick_check: {exc}; no changes were made"
                ) from exc
            if incompatible:
                details = "; ".join(
                    f"{table}: missing {', '.join(columns)}"
                    for table, columns in sorted(incompatible.items())
                )
                raise ProvisioningError(
                    f"Existing database has incompatible required columns ({details}); no changes were made"
                )
            if backup_existing and (missing or journal != "wal"):
                report.backup_path = str(self._backup())
                report.actions.append("Created consistent SQLite backup before schema changes")
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.db_path.touch(mode=0o600, exist_ok=False)
            report.created = True
            report.actions.append("Created local SQLite database")
            self._restrict_permissions(self.db_path)

        try:
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA busy_timeout=10000")
                conn.execute("BEGIN IMMEDIATE")
                conn.rollback()
        except Exception as exc:
            raise ProvisioningError(f"Database is not writable: {exc}") from exc

        for component, initializer in self._initializers():
            instance = None
            try:
                instance = initializer()
                report.actions.append(f"Initialized {component} schema")
            except Exception as exc:
                report.errors.append(f"{component}: {exc}")
            finally:
                if instance is not None:
                    close = getattr(instance, "stop" if component == "UDL" else "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception as exc:
                            report.warnings.append(f"{component} cleanup: {exc}")

        final = self.status()
        report.schemas = final.schemas
        report.table_count = final.table_count
        report.database_bytes = final.database_bytes
        report.journal_mode = final.journal_mode
        report.quick_check = final.quick_check
        report.ready = final.ready and not report.errors
        report.warnings.extend(final.warnings)
        if not report.ready and not report.errors:
            report.errors.append("Required schema verification failed")
        if report.ready:
            report.actions.append("Verified connectivity, write access, required schemas, and database health")
        return report

    def _initializers(self) -> list[tuple[str, Callable[[], Any]]]:
        def monitor_schema() -> None:
            from monitor import _init_monitor_db
            _init_monitor_db(self.db_path)

        def udl_core() -> Any:
            from udl.udl_core import UDLCore
            return UDLCore(db_path=self.db_path)

        return [
            ("engineering registry", lambda: __import__("registry.feature_registry", fromlist=["FeatureRegistry"]).FeatureRegistry(self.db_path)),
            ("engineering memory", lambda: __import__("memory.engineering_memory", fromlist=["EngineeringMemory"]).EngineeringMemory(self.db_path)),
            ("orchestrator", lambda: __import__("orchestrator", fromlist=["EngineeringOrchestrator"]).EngineeringOrchestrator(self.db_path)),
            ("repair plans", lambda: __import__("repair.repair_store", fromlist=["RepairStore"]).RepairStore(self.db_path)),
            ("patch generator", lambda: __import__("repair.patch_generator_engine", fromlist=["PatchGeneratorEngine"]).PatchGeneratorEngine(self.db_path)),
            ("rollback", lambda: __import__("repair.rollback_engine", fromlist=["RollbackEngine"]).RollbackEngine(self.db_path)),
            ("repair outcomes", lambda: __import__("repair.learning_engine", fromlist=["LearningEngine"]).LearningEngine(self.db_path)),
            ("repair policy", lambda: __import__("policies.repair_policy_engine", fromlist=["RepairPolicyEngine"]).RepairPolicyEngine(self.db_path)),
            ("digital twin graph", lambda: __import__("digital_twin.persistence", fromlist=["GraphPersistence"]).GraphPersistence(self.db_path)),
            ("digital twin events", lambda: __import__("digital_twin.event_store", fromlist=["EventStore"]).EventStore(self.db_path)),
            ("monitor", monitor_schema),
            ("heartbeat", lambda: __import__("heartbeat", fromlist=["HeartbeatMonitor"]).HeartbeatMonitor(db_path=self.db_path, skip_trigger=True)),
            ("UDL", udl_core),
            ("intelligence memory", lambda: __import__("intelligence.memory.memory_repository", fromlist=["MemoryRepository"]).MemoryRepository(self.db_path)),
            ("engineering memory repository", lambda: __import__("intelligence.engmemory.engineering_memory_repository", fromlist=["EngineeringMemoryRepository"]).EngineeringMemoryRepository(self.db_path)),
            ("knowledge snapshots", lambda: __import__("intelligence.knowledge.knowledge_store", fromlist=["KnowledgeStore"]).KnowledgeStore(self.db_path)),
            ("feedback", lambda: __import__("intelligence.learning.feedback_processor", fromlist=["FeedbackProcessor"]).FeedbackProcessor(self.db_path)),
            ("runtime intelligence", lambda: __import__("intelligence.runtime.runtime_store", fromlist=["RuntimeStore"]).RuntimeStore(self.db_path)),
            ("observability", lambda: __import__("observability.store", fromlist=["ObservabilityStore"]).ObservabilityStore(self.db_path, archive_dir=config.observability_archive_dir / "archives")),
        ]

    def _validate_target(self) -> None:
        if self.db_path.exists() and not self.db_path.is_file():
            raise ProvisioningError("Configured database path is not a regular file")
        if self.db_path.exists() and self.db_path.stat().st_size > 0:
            with self.db_path.open("rb") as handle:
                if handle.read(16) != b"SQLite format 3\x00":
                    raise ProvisioningError("Existing file is not a SQLite database; it was not modified")

    @contextmanager
    def _connect(self, *, read_only: bool = False) -> Iterator[sqlite3.Connection]:
        if read_only:
            conn = sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True, timeout=10)
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _backup(self) -> Path:
        backup_dir = self.db_path.parent / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup = backup_dir / f"{self.db_path.stem}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}.db"
        with self._connect(read_only=True) as source:
            destination = sqlite3.connect(str(backup))
            try:
                with destination:
                    source.backup(destination)
                    if destination.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                        raise ProvisioningError("Backup verification failed")
            finally:
                destination.close()
        self._restrict_permissions(backup)
        return backup

    @staticmethod
    def _restrict_permissions(path: Path) -> None:
        if os.name != "nt":
            path.chmod(0o600)

    @staticmethod
    def _table_count(conn: sqlite3.Connection) -> int:
        return int(conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0])

    def _missing_tables(self, conn: sqlite3.Connection) -> list[str]:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        return [table for required in REQUIRED_SCHEMAS.values() for table in required if table not in tables]

    def _incompatible_tables(self, conn: sqlite3.Connection) -> dict[str, list[str]]:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        incompatible: dict[str, list[str]] = {}
        for table, required in REQUIRED_COLUMNS.items():
            if table not in tables:
                continue
            actual = {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}
            missing = [column for column in required if column not in actual]
            if missing:
                incompatible[table] = missing
        return incompatible

    def _schema_status(
        self, conn: sqlite3.Connection, incompatible: dict[str, list[str]] | None = None,
    ) -> dict[str, dict[str, Any]]:
        incompatible = incompatible or {}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        return {
            component: {
                "present": [table for table in required if table in tables],
                "missing": [table for table in required if table not in tables],
                "missing_columns": {table: incompatible[table] for table in required if table in incompatible},
            }
            for component, required in REQUIRED_SCHEMAS.items()
        }


def provision_database(db_path: Path | str | None = None) -> ProvisioningReport:
    return DatabaseProvisioner(db_path).provision()


def database_status(db_path: Path | str | None = None) -> ProvisioningReport:
    return DatabaseProvisioner(db_path).status()


def ensure_database_ready(db_path: Path | str | None = None) -> ProvisioningReport:
    report = provision_database(db_path)
    if not report.ready:
        raise ProvisioningError("; ".join(report.errors) or "Database readiness verification failed")
    return report
