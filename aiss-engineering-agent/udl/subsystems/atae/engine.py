"""UDL Subsystem 7 — AI Threat Analysis Engine (ATAE).

Consumes UnifiedSecurityEvent messages from all 9 other subsystems,
normalizes them, builds a threat graph using NetworkX, and produces
ranked ThreatHypothesis records with AnalysisExplanation.

Key rule: ATAE SHALL NOT trigger any ContainmentAction based solely on
confidence scores. Consequential actions require human approval or a
PolicyDecision of ALLOW from the Policy_Store.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from udl.events.bus import EventBus
from udl.events.models import EventSeverity, EventType, SubsystemID, UnifiedSecurityEvent
from udl.policy.store import PolicyStore

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS atae_normalized_events (
    event_id    TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'info',
    timestamp   TEXT NOT NULL,
    payload     TEXT NOT NULL DEFAULT '{}',
    correlation_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ane_source ON atae_normalized_events(source);
CREATE INDEX IF NOT EXISTS idx_ane_corr ON atae_normalized_events(correlation_id);

CREATE TABLE IF NOT EXISTS atae_hypotheses (
    hypothesis_id   TEXT PRIMARY KEY,
    description     TEXT NOT NULL DEFAULT '',
    confidence      REAL DEFAULT 0.0,
    risk_level      TEXT NOT NULL DEFAULT 'low',
    evidence_ids    TEXT NOT NULL DEFAULT '[]',
    explanation     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'active',  -- active, explained, unexplained, resolved
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ah_status ON atae_hypotheses(status);
CREATE INDEX IF NOT EXISTS idx_ah_risk ON atae_hypotheses(risk_level);
"""

MAX_GRAPH_NODES = 10000
ANALYSIS_INTERVAL_S = 30


class ThreatHypothesis(BaseModel):
    hypothesis_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:16])
    description: str = ""
    confidence: float = 0.0
    risk_level: str = "low"  # low, medium, high, critical
    evidence_ids: list[str] = Field(default_factory=list)
    explanation: str = ""
    status: str = "active"  # active, explained, unexplained, resolved
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AIThreatAnalysisEngine:
    """ATAE engine — evidence correlation, threat graph, hypothesis ranking.

    Subscribes to all 9 other subsystems' events via the Event_Bus.
    Never triggers actions directly — only produces ThreatHypothesis records.
    """

    def __init__(
        self,
        db_path: Path | None = None,
        event_bus: EventBus | None = None,
        policy_store: PolicyStore | None = None,
    ) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._bus = event_bus
        self._policy = policy_store
        self._conn: sqlite3.Connection | None = None
        self._running = False
        self._analysis_thread: threading.Thread | None = None
        self._unsubscribe_fns: list = []
        self._event_buffer: list[UnifiedSecurityEvent] = []
        self._event_buffer_lock = threading.Lock()
        # Threat graph
        try:
            import networkx as nx
            self._graph: Any = nx.DiGraph()
        except ImportError:
            self._graph = None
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

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        # Subscribe to ALL subsystems including USR (which publishes SECURITY_STATE_UPDATED
        # and MODULE_HEALTH events — both important for complete threat picture)
        for sub in [SubsystemID.ZTAC, SubsystemID.ETD, SubsystemID.DPPG, SubsystemID.NDI,
                     SubsystemID.ISP, SubsystemID.ASM, SubsystemID.TCE, SubsystemID.DRR,
                     SubsystemID.USR]:
            unsub = self._bus.subscribe(sub, self._on_event)
            self._unsubscribe_fns.append(unsub)

        self._analysis_thread = threading.Thread(
            target=self._analysis_loop, daemon=True, name="atae-analysis"
        )
        self._analysis_thread.start()
        logger.info("ATAE: started, subscribed to all 10 subsystem events (including USR)")

    def stop(self) -> None:
        self._running = False
        for unsub in self._unsubscribe_fns:
            try:
                unsub()
            except Exception:
                pass
        self._unsubscribe_fns.clear()

    # ── Event ingestion ────────────────────────────────────────────────

    def _on_event(self, event: UnifiedSecurityEvent) -> None:
        """Buffer incoming events for batch analysis."""
        with self._event_buffer_lock:
            self._event_buffer.append(event)
            # Keep buffer bounded
            if len(self._event_buffer) > 5000:
                self._event_buffer = self._event_buffer[-2500:]

    def _persist_event(self, event: UnifiedSecurityEvent) -> None:
        """Persist a normalized event."""
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO atae_normalized_events
                   (event_id, source, event_type, severity, timestamp, payload, correlation_id)
                   VALUES (?,?,?,?,?,?,?)""",
                (event.event_id, event.source_subsystem.value, event.event_type.value,
                 event.severity.value, event.timestamp.isoformat(),
                 json.dumps(event.payload, default=str), event.correlation_id),
            )
            self.conn.commit()
        except Exception:
            pass

    # ── Analysis ───────────────────────────────────────────────────────

    def _analysis_loop(self) -> None:
        while self._running:
            time.sleep(ANALYSIS_INTERVAL_S)
            try:
                self.run_analysis_cycle()
            except Exception as exc:
                logger.error("ATAE: analysis cycle failed: %s", exc)

    def run_analysis_cycle(self) -> list[ThreatHypothesis]:
        """Process buffered events, update threat graph, produce hypotheses."""
        # Drain buffer
        with self._event_buffer_lock:
            events = self._event_buffer[:]
            self._event_buffer.clear()

        if not events:
            return []

        return self._analyze_events(events)

    def run_analysis_cycle_with_events(self, events: list[UnifiedSecurityEvent]) -> list[ThreatHypothesis]:
        """Analyze a specific set of events directly (for testing)."""
        return self._analyze_events(events)

    def _analyze_events(self, events: list[UnifiedSecurityEvent]) -> list[ThreatHypothesis]:

        # Persist events
        for ev in events:
            self._persist_event(ev)

        # Update threat graph
        self._update_graph(events)

        # Correlate by correlation_id
        correlations: dict[str, list[UnifiedSecurityEvent]] = {}
        for ev in events:
            key = ev.correlation_id or ev.event_id
            correlations.setdefault(key, []).append(ev)

        # Produce hypotheses for correlated HIGH/CRITICAL events
        hypotheses: list[ThreatHypothesis] = []
        for corr_id, correlated in correlations.items():
            high_sev = [e for e in correlated if e.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL)]
            if len(high_sev) < 1:
                continue

            # Build hypothesis
            sources = [e.source_subsystem.value for e in correlated]
            descriptions = [e.event_type.value for e in correlated]
            evidence_ids = [e.event_id for e in correlated]

            # Confidence: based on number of sources and severity
            confidence = min(1.0, len(set(sources)) * 0.3 + len(high_sev) * 0.15)

            # Risk level
            has_critical = any(e.severity == EventSeverity.CRITICAL for e in correlated)
            risk_level = "critical" if has_critical else ("high" if confidence > 0.5 else "medium")

            # Explanation (cites at least 2 evidence records)
            explanation = self._build_explanation(correlated)

            if not explanation:
                # UNEXPLAINED — don't promote
                hyp = ThreatHypothesis(
                    description=f"Correlated events from {', '.join(set(sources))}: {', '.join(descriptions[:3])}",
                    confidence=confidence,
                    risk_level=risk_level,
                    evidence_ids=evidence_ids[:10],
                    explanation="",
                    status="unexplained",
                )
            else:
                hyp = ThreatHypothesis(
                    description=f"Correlated threat from {', '.join(set(sources))}: {', '.join(descriptions[:3])}",
                    confidence=confidence,
                    risk_level=risk_level,
                    evidence_ids=evidence_ids[:10],
                    explanation=explanation,
                    status="explained",
                )

            self._persist_hypothesis(hyp)
            hypotheses.append(hyp)

        # Publish ranked hypotheses
        if hypotheses and self._bus:
            ranked = sorted(hypotheses, key=lambda h: h.confidence, reverse=True)
            try:
                self._bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ATAE,
                    event_type=EventType.THREAT_RANKED,
                    severity=EventSeverity.HIGH if any(h.risk_level in ("high", "critical") for h in ranked) else EventSeverity.INFO,
                    payload={
                        "hypothesis_count": len(ranked),
                        "top_hypothesis": ranked[0].model_dump(mode="json") if ranked else None,
                        "ranked": [h.model_dump(mode="json") for h in ranked[:10]],
                    },
                ))
            except Exception as exc:
                logger.error("ATAE: event publish failed: %s", exc)

        return hypotheses

    def _build_explanation(self, events: list[UnifiedSecurityEvent]) -> str:
        """Build a human-readable explanation citing at least 2 evidence records.

        Returns empty string if fewer than 2 evidence records are available.
        """
        if len(events) < 2:
            return ""

        parts: list[str] = []
        for ev in events[:5]:
            source = ev.source_subsystem.value.upper()
            etype = ev.event_type.value
            desc = ev.payload.get("description", ev.payload.get("reason", ""))
            parts.append(f"{source} reported {etype}" + (f": {desc}" if desc else ""))

        explanation = (
            f"This hypothesis is supported by {len(events)} correlated events. "
            + ". ".join(parts) + "."
        )
        return explanation

    def _update_graph(self, events: list[UnifiedSecurityEvent]) -> None:
        """Update the NetworkX threat graph with event entities."""
        if self._graph is None:
            return
        for ev in events:
            # Add event as a node
            node_id = f"event:{ev.event_id}"
            self._graph.add_node(node_id, **{
                "type": "event",
                "source": ev.source_subsystem.value,
                "event_type": ev.event_type.value,
                "severity": ev.severity.value,
                "timestamp": ev.timestamp.isoformat(),
            })
            # Link to correlation group
            if ev.correlation_id:
                corr_node = f"corr:{ev.correlation_id}"
                self._graph.add_node(corr_node, type="correlation")
                self._graph.add_edge(node_id, corr_node, type="correlated_with")

        # Evict if over limit
        if self._graph.number_of_nodes() > MAX_GRAPH_NODES:
            # Remove oldest, lowest-risk nodes
            nodes = list(self._graph.nodes(data=True))
            nodes.sort(key=lambda x: x[1].get("timestamp", ""), reverse=False)
            to_remove = nodes[:self._graph.number_of_nodes() - MAX_GRAPH_NODES]
            self._graph.remove_nodes_from([n[0] for n in to_remove])

    def _persist_hypothesis(self, hyp: ThreatHypothesis) -> None:
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO atae_hypotheses
                   (hypothesis_id, description, confidence, risk_level,
                    evidence_ids, explanation, status, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (hyp.hypothesis_id, hyp.description, hyp.confidence,
                 hyp.risk_level, json.dumps(hyp.evidence_ids),
                 hyp.explanation, hyp.status, hyp.created_at.isoformat()),
            )
            self.conn.commit()
        except Exception as exc:
            logger.error("ATAE: hypothesis persist failed: %s", exc)

    # ── Query ─────────────────────────────────────────────────────────

    def get_hypotheses(self, status: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if status:
            rows = self.conn.execute(
                "SELECT * FROM atae_hypotheses WHERE status=? ORDER BY created_at DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM atae_hypotheses ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for row in rows:
            entry = dict(row)
            entry["evidence_ids"] = json.loads(entry.get("evidence_ids") or "[]")
            results.append(entry)
        return results

    def detect_contradictions(self) -> list[dict[str, Any]]:
        """Phase 7: Detect contradictory hypotheses — hypotheses sharing evidence
        but pointing to different risk levels or conflicting descriptions.

        A contradiction exists when two 'explained' hypotheses share one or more
        evidence_ids but have different risk_levels. This can indicate either
        genuine ambiguity (the evidence supports multiple threat models) or a
        logic error in the correlation.

        Returns list of contradiction records: {hyp_a, hyp_b, shared_evidence}.
        """
        rows = self.conn.execute(
            "SELECT * FROM atae_hypotheses WHERE status='explained' ORDER BY created_at DESC LIMIT 100"
        ).fetchall()

        hypotheses = []
        for row in rows:
            entry = dict(row)
            entry["evidence_ids"] = set(json.loads(entry.get("evidence_ids") or "[]"))
            hypotheses.append(entry)

        contradictions: list[dict[str, Any]] = []
        for i in range(len(hypotheses)):
            for j in range(i + 1, len(hypotheses)):
                a = hypotheses[i]
                b = hypotheses[j]
                shared = a["evidence_ids"] & b["evidence_ids"]
                if shared and a["risk_level"] != b["risk_level"]:
                    contradictions.append({
                        "hypothesis_a_id": a["hypothesis_id"],
                        "hypothesis_b_id": b["hypothesis_id"],
                        "risk_level_a": a["risk_level"],
                        "risk_level_b": b["risk_level"],
                        "shared_evidence_count": len(shared),
                        "shared_evidence_ids": list(shared)[:5],  # first 5
                        "detected_at": __import__("datetime").datetime.now(
                            __import__("datetime").timezone.utc
                        ).isoformat(),
                    })
        return contradictions

    def get_stats(self) -> dict[str, Any]:
        total = self.conn.execute("SELECT COUNT(*) as c FROM atae_normalized_events").fetchone()
        hyp_count = self.conn.execute("SELECT COUNT(*) as c FROM atae_hypotheses WHERE status='active'").fetchone()
        return {
            "total_events": total["c"] if total else 0,
            "active_hypotheses": hyp_count["c"] if hyp_count else 0,
            "graph_nodes": self._graph.number_of_nodes() if self._graph else 0,
            "graph_edges": self._graph.number_of_edges() if self._graph else 0,
        }

    def close(self) -> None:
        self.stop()
        if self._conn:
            self._conn.close()
            self._conn = None
