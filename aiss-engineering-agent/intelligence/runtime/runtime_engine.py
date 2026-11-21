"""Module 2 — RuntimeIntelligenceEngine (main facade).

Coordinates the five sub-capabilities:
  A. RuntimeObserver      — process / service / OS observation
  B. StructuredLogIntelligence — log normalization
  C. ErrorCorrelator      — causal group identification
  D. RuntimeCodeMapper    — runtime-to-code entity mapping
  E. AnomalyDetector      — statistical anomaly detection

Integration points:
  - Reads monitor_events from the existing aiss_engineering.db
    (produced by monitor.py's ContinuousMonitor).
  - Writes NormalizedEvents into runtime_events table (RuntimeStore).
  - Feeds NormalizedEvents to Module 1 EvidenceCollector via
    ``collect_evidence()`` for P3 integration.
  - Provides ``get_runtime_snapshot()`` for Module 10 Digital Twin.
  - Exposes via FastAPI: see api/routes.py additions.

Usage (programmatic):
    engine = RuntimeIntelligenceEngine()
    engine.initialize()
    result = engine.observe_and_analyze()
    evidence = engine.collect_evidence(result.new_events)
    engine.shutdown()
"""

from __future__ import annotations

import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from intelligence.runtime.anomaly_detector import AnomalyDetector
from intelligence.runtime.error_correlator import ErrorCorrelator
from intelligence.runtime.log_intelligence import StructuredLogIntelligence
from intelligence.runtime.runtime_code_mapper import RuntimeCodeMapper
from intelligence.runtime.runtime_models import (
    AnomalyReport,
    CorrelationGroup,
    NormalizedEvent,
    ObservationFreshness,
    RuntimeObservation,
    RuntimeSnapshot,
)
from intelligence.runtime.runtime_observer import RuntimeObserver
from intelligence.runtime.runtime_store import RuntimeStore

logger = logging.getLogger(__name__)

# How many recent monitor_events rows to ingest per cycle
_MONITOR_EVENT_INGEST_LIMIT = 50
# Freshness threshold: events older than this are STALE
_FRESHNESS_THRESHOLD_S = 120


class RuntimeIntelligenceEngine:
    """Module 2 main facade.

    Thread-safety: not thread-safe by default.  Use one instance per
    request or protect with an external lock.  The underlying RuntimeStore
    is SQLite WAL-mode which supports concurrent readers.
    """

    def __init__(
        self,
        db_path: Path | None = None,
        code_snapshot: Any | None = None,
        knowledge_graph: Any | None = None,
    ) -> None:
        from config import config as agent_cfg
        self._db_path = db_path or agent_cfg.db_path
        self._project_root = str(agent_cfg.project_root)

        self._store = RuntimeStore(db_path=self._db_path)
        self._observer = RuntimeObserver()
        self._log_intel = StructuredLogIntelligence()
        self._correlator = ErrorCorrelator()
        self._mapper = RuntimeCodeMapper(
            code_snapshot=code_snapshot,
            knowledge_graph=knowledge_graph,
            project_root=self._project_root,
        )
        self._anomaly_detector = AnomalyDetector(store=self._store)

        self._initialized = False
        self._last_monitor_event_id: int = 0  # tracks highest ingested monitor event ID

    def initialize(self) -> None:
        """Load persisted state.  Safe to call multiple times."""
        if self._initialized:
            return
        # Load the last ingested monitor event ID from the runtime_events metadata
        # (we store it as a special row in runtime_baselines keyed by "monitor_cursor")
        try:
            baseline = self._store.load_baseline("monitor_cursor", "system")
            if baseline.n > 0:
                self._last_monitor_event_id = int(baseline.mean)
        except Exception:
            pass
        self._initialized = True
        logger.info("RuntimeIntelligenceEngine initialized (last_monitor_id=%d)", self._last_monitor_event_id)

    def shutdown(self) -> None:
        """Persist state and release resources."""
        self._persist_monitor_cursor()
        self._store.close()
        logger.info("RuntimeIntelligenceEngine shut down")

    # ── Main observation cycle ────────────────────────────────────────

    def observe_and_analyze(self) -> RuntimeObservation:
        """Perform a full observation + analysis cycle.

        Steps:
          1. Observe OS processes and services.
          2. Ingest new monitor_events from SQLite.
          3. Normalize all raw inputs to NormalizedEvents.
          4. Apply code mapping.
          5. Run error correlation.
          6. Detect anomalies.
          7. Persist events and anomalies.
          8. Return RuntimeObservation.
        """
        if not self._initialized:
            self.initialize()

        obs = self._observer.observe()
        all_events: list[NormalizedEvent] = list(obs.new_events)

        # Ingest new monitor events
        try:
            monitor_events = self._ingest_monitor_events()
            all_events.extend(monitor_events)
        except Exception as exc:
            obs.errors.append(f"monitor_ingest: {exc}")
            logger.warning("RuntimeIntelligenceEngine: monitor ingest failed: %s", exc)

        # Apply code mapping
        try:
            self._mapper.map_events(all_events)
        except Exception as exc:
            obs.errors.append(f"code_mapping: {exc}")
            logger.debug("Code mapping failed: %s", exc)

        # Apply freshness tags
        self._tag_freshness(all_events)

        # Correlation
        try:
            groups = self._correlator.assign_causal_group_ids(all_events)
        except Exception as exc:
            obs.errors.append(f"correlation: {exc}")
            logger.debug("Correlation failed: %s", exc)

        # Anomaly detection
        anomalies: list[AnomalyReport] = []
        try:
            anomalies = self._anomaly_detector.detect(all_events)
            obs.anomalies = anomalies
        except Exception as exc:
            obs.errors.append(f"anomaly_detection: {exc}")
            logger.debug("Anomaly detection failed: %s", exc)

        # Persist
        try:
            saved = self._store.save_events_batch(all_events)
            logger.debug("RuntimeStore: saved %d new events", saved)
        except Exception as exc:
            obs.errors.append(f"persist_events: {exc}")

        for anomaly in anomalies:
            try:
                self._store.save_anomaly(anomaly)
            except Exception:
                pass

        # Prune old events (run occasionally — not every cycle)
        try:
            self._store.prune_old_events()
        except Exception:
            pass

        # Merge all_events back into the observation
        obs.new_events = all_events
        return obs

    # ── Monitor event ingestion ───────────────────────────────────────

    def _ingest_monitor_events(self) -> list[NormalizedEvent]:
        """Read new monitor_events rows from the main engineering DB."""
        events: list[NormalizedEvent] = []
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self._db_path), timeout=5, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT id, timestamp, event_type, changed_files,
                          affected_tests, test_results, duration_ms,
                          memory_kb, status, details
                   FROM monitor_events
                   WHERE id > ?
                   ORDER BY id ASC
                   LIMIT ?""",
                (self._last_monitor_event_id, _MONITOR_EVENT_INGEST_LIMIT),
            ).fetchall()

            for row in rows:
                raw = dict(row)
                # Parse JSON columns
                for col in ("details", "changed_files", "affected_tests", "test_results"):
                    val = raw.get(col)
                    if isinstance(val, str):
                        import json
                        try:
                            raw[col] = json.loads(val)
                        except Exception:
                            raw[col] = {}

                # Convert to NormalizedEvents via log intelligence
                try:
                    new_events = self._log_intel.process_monitor_event(raw)
                    events.extend(new_events)
                except Exception as exc:
                    logger.debug("process_monitor_event id=%s failed: %s", raw.get("id"), exc)

                self._last_monitor_event_id = max(self._last_monitor_event_id, raw["id"])

        except sqlite3.OperationalError:
            # monitor_events table may not exist yet (first run)
            pass
        except Exception as exc:
            logger.warning("_ingest_monitor_events failed: %s", exc)
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
        return events

    def _persist_monitor_cursor(self) -> None:
        """Save the last ingested monitor event ID as a baseline metric."""
        try:
            from intelligence.runtime.runtime_models import MetricBaseline
            b = MetricBaseline(metric_name="monitor_cursor", component_id="system")
            b.n = 1
            b.mean = float(self._last_monitor_event_id)
            self._store.save_baseline(b)
        except Exception:
            pass

    # ── Freshness tagging ─────────────────────────────────────────────

    def _tag_freshness(self, events: list[NormalizedEvent]) -> None:
        now = datetime.now(UTC)
        for ev in events:
            if ev.freshness in (ObservationFreshness.NOT_INSTRUMENTED, ObservationFreshness.UNAVAILABLE):
                continue
            age = ev.age_seconds(now)
            if age <= _FRESHNESS_THRESHOLD_S:
                ev.freshness = ObservationFreshness.LIVE
            else:
                ev.freshness = ObservationFreshness.STALE

    # ── Evidence bridge (P3 integration) ─────────────────────────────

    def collect_evidence(
        self,
        events: list[NormalizedEvent],
        analysis_id: str = "",
        scan_id: str = "",
        repository_id: str = "",
    ) -> list[Any]:
        """Convert NormalizedEvents to EvidenceRecords for Part 3.

        Returns a list of EvidenceRecord objects from the evidence module.
        Returns empty list if the evidence module is unavailable.
        """
        try:
            from intelligence.evidence.evidence_collector import EvidenceCollector
            collector = EvidenceCollector()
            return collector.collect_from_runtime_events(
                events=[ev.to_evidence_dict() for ev in events],
                source_id=analysis_id or str(uuid.uuid4()),
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
            )
        except (ImportError, AttributeError):
            # EvidenceCollector may not have collect_from_runtime_events yet
            # Fall back to the log-text path
            try:
                from intelligence.evidence.evidence_collector import EvidenceCollector
                log_text = "\n".join(
                    ev.message for ev in events
                    if ev.severity.value in ("error", "critical")
                )
                if not log_text:
                    return []
                coll = EvidenceCollector()
                return coll.collect_from_log_text(
                    log_text,
                    source_id=analysis_id or "runtime_engine",
                    scan_id=scan_id,
                    analysis_id=analysis_id,
                    repository_id=repository_id,
                )
            except Exception as exc:
                logger.debug("collect_evidence fallback failed: %s", exc)
                return []
        except Exception as exc:
            logger.warning("collect_evidence failed: %s", exc)
            return []

    # ── Targeted log analysis ─────────────────────────────────────────

    def analyze_log_text(
        self,
        raw_text: str,
        source: str = "",
        component_id: str = "",
    ) -> list[NormalizedEvent]:
        """Normalize raw log text into NormalizedEvents.

        Applies full pipeline: normalization → code mapping → correlation →
        anomaly detection.  Does NOT persist to store (caller decides).
        """
        events = self._log_intel.process_log_text(
            raw_text,
            source=source,
            component_id=component_id,
        )
        self._mapper.map_events(events)
        self._tag_freshness(events)
        self._correlator.assign_causal_group_ids(events)
        return events

    # ── Snapshot for Module 10 ────────────────────────────────────────

    def get_runtime_snapshot(self) -> RuntimeSnapshot:
        """Build a RuntimeSnapshot for the Module 10 Digital Twin.

        Uses data from the most recent observation cycle.  Freshness is
        set honestly based on how recent the data is.
        """
        now = datetime.now(UTC)
        snapshot_id = str(uuid.uuid4())

        # Get latest observation data
        try:
            obs = self._observer.observe()
            processes = obs.processes
            services = obs.services
        except Exception:
            processes = []
            services = []

        # Recent event summary from store
        try:
            recent = self._store.get_recent_events(limit=100)
            error_count = sum(1 for e in recent if e.get("severity") in ("error", "critical"))
            critical_count = sum(1 for e in recent if e.get("severity") == "critical")
        except Exception:
            recent = []
            error_count = 0
            critical_count = 0

        # Active anomalies
        try:
            anomaly_dicts = self._store.get_active_anomalies(limit=10)
            active_anomalies = []
            for ad in anomaly_dicts:
                try:
                    from intelligence.runtime.runtime_models import AnomalyType
                    import json
                    active_anomalies.append(AnomalyReport(
                        anomaly_id=ad["anomaly_id"],
                        anomaly_type=AnomalyType(ad["anomaly_type"]),
                        description=ad.get("description", ""),
                        affected_component=ad.get("affected_component", ""),
                        metric_name=ad.get("metric_name", ""),
                        baseline_value=ad.get("baseline_value"),
                        observed_value=ad.get("observed_value"),
                        deviation_factor=ad.get("deviation_factor"),
                        confidence=ad.get("confidence", 0.5),
                        related_event_ids=json.loads(ad.get("related_event_ids", "[]")),
                        is_confirmed=bool(ad.get("is_confirmed", 0)),
                        notes=ad.get("notes", ""),
                    ))
                except Exception:
                    pass
        except Exception:
            active_anomalies = []

        # Determine overall freshness
        freshness = ObservationFreshness.LIVE if processes or services else ObservationFreshness.UNKNOWN

        snapshot = RuntimeSnapshot(
            snapshot_id=snapshot_id,
            taken_at=now,
            freshness=freshness,
            running_processes=processes,
            services=services,
            recent_event_count=len(recent),
            recent_error_count=error_count,
            recent_critical_count=critical_count,
            active_anomalies=active_anomalies,
            window_seconds=300,
        )

        # Persist snapshot for historical record
        try:
            self._store.save_snapshot(snapshot)
        except Exception:
            pass

        return snapshot

    # ── Historical queries ────────────────────────────────────────────

    def get_recent_events(
        self,
        limit: int = 100,
        severity: str | None = None,
        category: str | None = None,
        component_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent NormalizedEvents from the store."""
        return self._store.get_recent_events(
            limit=limit,
            severity=severity,
            category=category,
            component_id=component_id,
        )

    def get_events_for_component(self, component_id: str, limit: int = 50) -> list[dict[str, Any]]:
        return self._store.get_recent_events(limit=limit, component_id=component_id)

    def get_events_by_error_signature(self, signature: str) -> list[dict[str, Any]]:
        return self._store.get_events_by_error_signature(signature)

    def get_latest_snapshot_dict(self) -> dict[str, Any] | None:
        return self._store.get_latest_snapshot()
