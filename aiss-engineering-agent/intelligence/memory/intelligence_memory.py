"""IntelligenceMemory — high-level facade for intelligence persistence.

STAGE 7C: now persists evidence items and evidence-hypothesis links.
Phase A tables untouched. intel_ tables only.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from intelligence.memory.memory_repository import DuplicateOperationError, MemoryRepository

logger = logging.getLogger(__name__)


class IntelligenceMemory:
    """High-level memory interface for the intelligence subsystem."""

    def __init__(
        self,
        db_path: Path | None = None,
        phase_a_memory: Any | None = None,
    ) -> None:
        from intelligence.config.intelligence_config import intelligence_config
        self._db_path = db_path or intelligence_config.db_path
        self._repo = MemoryRepository(db_path=self._db_path)
        self._phase_a_memory = phase_a_memory

    # ── Execution persistence ──────────────────────────────────────────

    def save_execution(
        self,
        operation_id: str,
        operation_type: str,
        context_summary: dict[str, Any],
        reasoning_result: dict[str, Any],
        scored_result: dict[str, Any],
    ) -> int:
        """Persist a complete intelligence execution including evidence.

        Returns the new row ID. Handles DuplicateOperationError gracefully
        (logs warning, returns -1) so persistence failures never crash analysis.
        """
        hypotheses = reasoning_result.get("hypotheses", [])
        top_h = hypotheses[0] if hypotheses else {}
        evidence_count = int(reasoning_result.get("evidence_count", 0))
        has_contradictions = bool(reasoning_result.get("has_contradictions", False))
        confidence = float(scored_result.get("confidence", 0.0))
        confidence_band = str(scored_result.get("band", "INSUFFICIENT"))

        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()

        try:
            row_id = self._repo.save_execution(
                operation_id=operation_id,
                operation_type=operation_type,
                status="success" if confidence_band != "INSUFFICIENT" else "inconclusive",
                confidence=confidence,
                confidence_band=confidence_band,
                top_hypothesis_id=str(top_h.get("hypothesis_id", "")),
                top_hypothesis_claim=str(top_h.get("claim", "")),
                evidence_count=evidence_count,
                has_contradictions=has_contradictions,
                total_duration_ms=0,
                peak_memory_kb=0,
                started_at=now,
                completed_at=now,
            )
        except DuplicateOperationError as exc:
            logger.warning("Duplicate operation_id (non-fatal): %s", exc)
            return -1

        # Context snapshot
        self._repo.save_context_snapshot(operation_id, context_summary)

        # Reasoning trace
        trace = reasoning_result.get("trace", [])
        if trace:
            self._repo.save_reasoning_trace(operation_id, trace)

        # Hypotheses
        if hypotheses:
            self._repo.save_hypotheses(operation_id, hypotheses)

        # Evidence items (STAGE 7C)
        evidence_items = reasoning_result.get("evidence_items", [])
        if evidence_items:
            self._repo.save_evidence_items(operation_id, evidence_items)

        # Evidence links (STAGE 7C)
        evidence_links = reasoning_result.get("evidence_links", [])
        if evidence_links:
            self._repo.save_evidence_links(operation_id, evidence_links)

        # Phase A audit trail (optional)
        if self._phase_a_memory is not None:
            try:
                self._phase_a_memory.record_event(
                    "intelligence_execution",
                    {
                        "operation_id": operation_id,
                        "operation_type": operation_type,
                        "confidence": confidence,
                        "confidence_band": confidence_band,
                        "top_hypothesis": top_h.get("hypothesis_id", ""),
                        "evidence_count": evidence_count,
                    },
                )
            except Exception as exc:
                logger.warning("Phase A memory record failed (non-fatal): %s", exc)

        logger.debug(
            "Saved execution %s (confidence=%.3f band=%s)",
            operation_id, confidence, confidence_band,
        )
        return row_id

    # ── Read ───────────────────────────────────────────────────────────

    def get_execution(self, operation_id: str) -> dict[str, Any] | None:
        return self._repo.get_execution(operation_id)

    def get_recent_executions(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._repo.get_recent_executions(limit)

    def get_reasoning_trace(self, operation_id: str) -> list[str]:
        return self._repo.get_reasoning_trace(operation_id)

    def get_hypotheses(self, operation_id: str) -> list[dict[str, Any]]:
        return self._repo.get_hypotheses(operation_id)

    def get_context_snapshot(self, operation_id: str) -> dict[str, Any] | None:
        return self._repo.get_context_snapshot(operation_id)

    def get_evidence_items(self, operation_id: str) -> list[dict[str, Any]]:
        return self._repo.get_evidence_items(operation_id)

    def get_evidence_links(self, operation_id: str) -> list[dict[str, Any]]:
        return self._repo.get_evidence_links(operation_id)

    def close(self) -> None:
        self._repo.close()
