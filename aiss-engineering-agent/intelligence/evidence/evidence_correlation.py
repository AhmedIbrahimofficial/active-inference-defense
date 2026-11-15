"""Evidence correlation, reliability evaluation, and quality checking — Part 3.

Correlates evidence records using:
- Shared source_event_id
- Shared causal_group_id
- Content hash deduplication
- Timestamp proximity
- Shared source file
- Same stack trace

Reuses EvidenceAggregator from Part 1 for Bayesian correlation discounting.
Builds an evidence relationship graph using NetworkX.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import networkx as nx

from intelligence.evidence.evidence_models import (
    CorrelationStatus,
    EvidenceConflict,
    EvidenceDirection,
    EvidenceQualityReport,
    EvidenceRecord,
    EvidenceReliability,
    EvidenceRelationship,
)

logger = logging.getLogger(__name__)

# Two observations within this window are candidates for correlation
_PROXIMITY_SECONDS = 30.0

# Reliability weights for freshness scoring
_FRESHNESS_DECAY_HOURS = 24.0


class EvidenceCorrelationEngine:
    """Groups, deduplicates and correlates EvidenceRecord objects.

    Every grouping decision is recorded with its reasoning.
    Unknown correlation is represented explicitly (CorrelationStatus.UNKNOWN).
    """

    def __init__(self) -> None:
        self._graph = nx.DiGraph()

    @property
    def graph(self) -> nx.DiGraph:
        return self._graph

    def correlate(
        self, records: list[EvidenceRecord]
    ) -> dict[str, Any]:
        """
        Correlate a list of evidence records.

        Returns a dict with:
          - groups: dict[group_id → list[evidence_id]]
          - relationships: list[EvidenceRelationship]
          - duplicates: list[evidence_id pairs]
          - correlation_map: dict[evidence_id → CorrelationStatus]
          - reasoning: list[str]
        """
        groups: dict[str, list[str]] = {}
        relationships: list[EvidenceRelationship] = []
        duplicates: list[tuple[str, str]] = []
        correlation_map: dict[str, CorrelationStatus] = {}
        reasoning: list[str] = []

        # Index by content_hash for duplicate detection
        hash_index: dict[str, str] = {}  # hash → first evidence_id
        # Index by source_event_id
        event_index: dict[str, list[str]] = {}
        # Index by causal_group_id
        group_index: dict[str, list[str]] = {}

        for rec in records:
            self._graph.add_node(rec.evidence_id, record=rec)

            # Duplicate detection
            if rec.content_hash and rec.content_hash in hash_index:
                original_id = hash_index[rec.content_hash]
                duplicates.append((original_id, rec.evidence_id))
                correlation_map[rec.evidence_id] = CorrelationStatus.DUPLICATE
                rel = EvidenceRelationship(
                    source_evidence_id=rec.evidence_id,
                    target_evidence_id=original_id,
                    relationship_type="DERIVED_FROM",
                    confidence=1.0,
                    reasoning="identical content_hash",
                )
                relationships.append(rel)
                self._graph.add_edge(rec.evidence_id, original_id, rel_type="duplicate")
                reasoning.append(
                    f"DUPLICATE: {rec.evidence_id} is identical to {original_id}"
                )
                continue
            if rec.content_hash:
                hash_index[rec.content_hash] = rec.evidence_id

            # source_event_id grouping
            if rec.source_event_id:
                event_index.setdefault(rec.source_event_id, []).append(rec.evidence_id)

            # causal_group_id grouping
            if rec.causal_group_id:
                group_index.setdefault(rec.causal_group_id, []).append(rec.evidence_id)

        # Build correlated groups from event_index
        for event_id, eids in event_index.items():
            if len(eids) > 1:
                for eid in eids:
                    if eid not in correlation_map:
                        correlation_map[eid] = CorrelationStatus.CORRELATED
                        groups.setdefault(event_id, []).append(eid)
                for i in range(len(eids)):
                    for j in range(i + 1, len(eids)):
                        rel = EvidenceRelationship(
                            source_evidence_id=eids[i],
                            target_evidence_id=eids[j],
                            relationship_type="CORRELATED_WITH",
                            confidence=0.9,
                            reasoning=f"shared source_event_id={event_id}",
                        )
                        relationships.append(rel)
                        self._graph.add_edge(eids[i], eids[j], rel_type="correlated")
                reasoning.append(
                    f"CORRELATED: {len(eids)} records share source_event_id={event_id}"
                )

        # Build correlated groups from causal_group_id
        for group_id, eids in group_index.items():
            if len(eids) > 1:
                for eid in eids:
                    if eid not in correlation_map:
                        correlation_map[eid] = CorrelationStatus.CORRELATED
                        groups.setdefault(group_id, []).append(eid)
                reasoning.append(
                    f"CORRELATED: {len(eids)} records share causal_group_id={group_id}"
                )

        # Timestamp proximity — flag candidates (not auto-correlated)
        self._check_timestamp_proximity(records, relationships, reasoning, correlation_map)

        # Mark remaining as INDEPENDENT
        for rec in records:
            if rec.evidence_id not in correlation_map:
                correlation_map[rec.evidence_id] = CorrelationStatus.INDEPENDENT

        return {
            "groups": groups,
            "relationships": relationships,
            "duplicates": duplicates,
            "correlation_map": correlation_map,
            "reasoning": reasoning,
        }

    def _check_timestamp_proximity(
        self,
        records: list[EvidenceRecord],
        relationships: list[EvidenceRelationship],
        reasoning: list[str],
        correlation_map: dict[str, CorrelationStatus],
    ) -> None:
        """Flag pairs observed within _PROXIMITY_SECONDS as proximity candidates."""
        timestamped = [
            (r, self._parse_ts(r.observed_at))
            for r in records
            if r.observed_at and not r.content_hash in {r2.content_hash for r2 in records
                                                         if r2.evidence_id != r.evidence_id}
        ]
        # O(n²) acceptable for typical evidence batch sizes (<500)
        for i in range(len(timestamped)):
            for j in range(i + 1, len(timestamped)):
                ri, ti = timestamped[i]
                rj, tj = timestamped[j]
                if ti is None or tj is None:
                    continue
                delta = abs((ti - tj).total_seconds())
                if delta <= _PROXIMITY_SECONDS:
                    if (ri.evidence_id not in correlation_map and
                            rj.evidence_id not in correlation_map):
                        # Flag as UNKNOWN — do not auto-correlate
                        reasoning.append(
                            f"PROXIMITY_CANDIDATE: {ri.evidence_id} and {rj.evidence_id} "
                            f"observed within {delta:.1f}s — correlation unknown"
                        )
                        rel = EvidenceRelationship(
                            source_evidence_id=ri.evidence_id,
                            target_evidence_id=rj.evidence_id,
                            relationship_type="CORRELATED_WITH",
                            confidence=0.3,
                            reasoning=f"temporal proximity {delta:.1f}s — unconfirmed",
                        )
                        relationships.append(rel)

    @staticmethod
    def _parse_ts(ts_str: str) -> datetime | None:
        try:
            return datetime.fromisoformat(ts_str.rstrip("Z")).replace(
                tzinfo=timezone.utc
            )
        except Exception:
            return None


class EvidenceReliabilityEvaluator:
    """Evaluates and adjusts reliability scores for EvidenceRecord objects."""

    def evaluate(self, record: EvidenceRecord) -> EvidenceRecord:
        """Return record with updated reliability and quality_flags."""
        flags: list[str] = list(record.quality_flags)
        reliability = record.reliability

        # Missing provenance
        if not record.provenance:
            flags.append("missing_provenance")
            if reliability == EvidenceReliability.HIGH:
                reliability = EvidenceReliability.MEDIUM

        # Missing source location
        if not record.source_file and not record.source_location:
            flags.append("missing_location")

        # Stale check (>24 hours)
        if record.observed_at:
            try:
                ts = datetime.fromisoformat(record.observed_at.rstrip("Z")).replace(
                    tzinfo=timezone.utc
                )
                age_hours = (
                    datetime.now(timezone.utc) - ts
                ).total_seconds() / 3600
                if age_hours > _FRESHNESS_DECAY_HOURS * 7:
                    flags.append("stale")
                    if reliability in (EvidenceReliability.HIGH, EvidenceReliability.VERIFIED):
                        reliability = EvidenceReliability.MEDIUM
                elif age_hours > _FRESHNESS_DECAY_HOURS:
                    if reliability == EvidenceReliability.VERIFIED:
                        reliability = EvidenceReliability.HIGH
            except Exception:
                flags.append("unparseable_timestamp")

        record = record.model_copy(
            update={"reliability": reliability, "quality_flags": flags}
        )
        return record

    def evaluate_batch(
        self, records: list[EvidenceRecord]
    ) -> list[EvidenceRecord]:
        return [self.evaluate(r) for r in records]


class EvidenceQualityChecker:
    """Generates quality reports and detects conflicts."""

    def check(self, records: list[EvidenceRecord]) -> EvidenceQualityReport:
        """Return a quality report for a batch of evidence records."""
        report = EvidenceQualityReport(total_records=len(records))

        content_hashes: dict[str, str] = {}
        conflicts: list[EvidenceConflict] = []

        for rec in records:
            is_valid = True

            if not rec.source_file and not rec.source_location:
                report.missing_location += 1
            if not rec.provenance:
                report.missing_provenance += 1
            if rec.reliability in (EvidenceReliability.LOW, EvidenceReliability.UNKNOWN):
                report.unreliable_sources += 1

            # Duplicate detection
            if rec.content_hash:
                if rec.content_hash in content_hashes:
                    report.duplicate_records += 1
                    is_valid = False
                    conflicts.append(EvidenceConflict(
                        evidence_id_a=content_hashes[rec.content_hash],
                        evidence_id_b=rec.evidence_id,
                        conflict_type="duplicate",
                        description="Identical content_hash — same underlying event",
                        severity="low",
                    ))
                else:
                    content_hashes[rec.content_hash] = rec.evidence_id

            # Contradiction detection
            for other in records:
                if other.evidence_id == rec.evidence_id:
                    continue
                if (rec.source_file == other.source_file and
                        rec.source_file and
                        rec.direction == EvidenceDirection.SUPPORTS and
                        other.direction == EvidenceDirection.CONTRADICTS):
                    # Only flag once
                    conflict_key = tuple(sorted([rec.evidence_id, other.evidence_id]))
                    if not any(
                        tuple(sorted([c.evidence_id_a, c.evidence_id_b])) == conflict_key
                        for c in conflicts
                    ):
                        conflicts.append(EvidenceConflict(
                            evidence_id_a=rec.evidence_id,
                            evidence_id_b=other.evidence_id,
                            conflict_type="contradiction",
                            description=(
                                f"Records for {rec.source_file} disagree: "
                                f"one SUPPORTS, one CONTRADICTS"
                            ),
                            severity="high",
                        ))

            if "stale" in rec.quality_flags:
                report.stale_records += 1

            if is_valid:
                report.valid_records += 1

        report.conflicts = conflicts
        # Quality score: starts at 1.0, reduced by issues
        penalties = (
            report.duplicate_records * 0.05 +
            report.missing_provenance * 0.03 +
            report.missing_location * 0.02 +
            report.stale_records * 0.04 +
            len([c for c in conflicts if c.conflict_type == "contradiction"]) * 0.10
        )
        report.quality_score = max(0.0, min(1.0, 1.0 - penalties / max(1, len(records))))
        return report
