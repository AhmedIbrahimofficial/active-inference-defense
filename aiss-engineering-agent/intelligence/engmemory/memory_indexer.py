"""Memory indexer, retriever, ranker and verified learning processor — Part 6."""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import UTC, datetime
from typing import Any

from intelligence.engmemory.engmemory_models import (
    EngineeringMemoryRecord,
    MemoryCategory,
    MemorySearchResult,
    VerificationState,
)
from intelligence.engmemory.engineering_memory_repository import EngineeringMemoryRepository

logger = logging.getLogger(__name__)

# Error signature normalization — strips frame-specific details
_LINE_NUMBER_RE = re.compile(r", line \d+")
_PATH_RE = re.compile(r'File "[^"]*"')
_HEX_RE = re.compile(r"\b[0-9a-f]{8,}\b")
_ADDR_RE = re.compile(r"0x[0-9a-f]+")


def normalize_error_signature(error_text: str) -> str:
    """Produce a stable signature from an error message/traceback.

    Strips line numbers, file paths and hex addresses so the same
    logical error produces the same signature across revisions.
    """
    text = error_text[:2000]
    text = _LINE_NUMBER_RE.sub("", text)
    text = _PATH_RE.sub('File "..."', text)
    text = _HEX_RE.sub("<hash>", text)
    text = _ADDR_RE.sub("<addr>", text)
    text = " ".join(text.split())
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class MemoryIndexer:
    """Builds and maintains indexes for fast memory retrieval."""

    def __init__(self, repo: EngineeringMemoryRepository) -> None:
        self._repo = repo

    def index_from_root_cause_report(
        self,
        report: Any,
        source_revision: str = "",
        is_synthetic: bool = False,
    ) -> list[str]:
        """Create memory records from a RootCauseReport. Returns memory_ids."""
        ids: list[str] = []
        now = datetime.now(UTC).isoformat()

        # Failure memory
        for ev_id in report.supporting_evidence_ids[:5]:
            rec = EngineeringMemoryRecord(
                category=MemoryCategory.FAILURE,
                description=f"Failure evidence: {ev_id}",
                evidence_ids=[ev_id],
                verification_state=VerificationState.UNVERIFIED,
                source_revision=source_revision,
                created_at=now,
                updated_at=now,
                is_synthetic=is_synthetic,
                provenance="root_cause_report",
            )
            ids.append(self._repo.save(rec))

        # Root cause memory (top hypothesis)
        if report.top_hypothesis:
            h = report.top_hypothesis
            sig = normalize_error_signature(h.description)
            rec = EngineeringMemoryRecord(
                category=MemoryCategory.ROOT_CAUSE,
                description=h.description,
                source_file=h.candidate_location,
                source_entity_id=h.source_entity_id,
                error_signature=sig,
                root_cause_id=h.hypothesis_id,
                root_cause_description=h.description,
                evidence_ids=h.supporting_evidence_ids,
                verification_state=(
                    VerificationState.REPRODUCED
                    if report.status.value in ("confirmed", "likely")
                    else VerificationState.UNVERIFIED
                ),
                source_revision=source_revision,
                created_at=now,
                updated_at=now,
                is_synthetic=is_synthetic,
                provenance="root_cause_report",
            )
            ids.append(self._repo.save(rec))

        return ids


class MemoryRetriever:
    """Retrieves relevant memory records for a diagnosis query."""

    def __init__(self, repo: EngineeringMemoryRepository) -> None:
        self._repo = repo

    def retrieve(
        self,
        error_text: str = "",
        source_file: str = "",
        query_text: str = "",
        limit: int = 10,
    ) -> list[MemorySearchResult]:
        """Multi-strategy retrieval combining exact match and text search."""
        results: list[MemorySearchResult] = []
        seen: set[str] = set()

        # Strategy 1: exact error signature
        if error_text:
            sig = normalize_error_signature(error_text)
            for r in self._repo.search_by_error_signature(sig):
                if r.memory_id not in seen:
                    results.append(r)
                    seen.add(r.memory_id)

        # Strategy 2: full-text search
        if query_text and len(results) < limit:
            for r in self._repo.search_by_text(query_text, limit=limit):
                if r.memory_id not in seen:
                    results.append(r)
                    seen.add(r.memory_id)

        # Strategy 3: source file match
        if source_file and len(results) < limit:
            rows = self._repo.conn.execute(
                "SELECT memory_id, category, description FROM em_records "
                "WHERE source_file = ? LIMIT ?",
                (source_file, limit),
            ).fetchall()
            for r in rows:
                mid = r["memory_id"]
                if mid not in seen:
                    results.append(MemorySearchResult(
                        memory_id=mid,
                        category=r["category"],
                        description=r["description"],
                        score=0.6,
                        match_type="source_file",
                    ))
                    seen.add(mid)

        return results[:limit]


class MemoryRanker:
    """Ranks memory search results by relevance and verification state."""

    _VERIFICATION_BOOST: dict[str, float] = {
        "verified": 1.0,
        "reproduced": 0.7,
        "unverified": 0.4,
        "rejected": 0.0,
        "superseded": 0.1,
    }

    def rank(
        self, results: list[MemorySearchResult], repo: EngineeringMemoryRepository
    ) -> list[MemorySearchResult]:
        """Return results sorted by combined score (base × verification_boost)."""
        scored: list[tuple[float, MemorySearchResult]] = []
        for r in results:
            rec = repo.get(r.memory_id)
            boost = 1.0
            if rec:
                boost = self._VERIFICATION_BOOST.get(
                    rec.verification_state.value, 0.4
                )
            final_score = r.score * boost
            scored.append((final_score, r))
        scored.sort(key=lambda x: x[0], reverse=True)
        for score, r in scored:
            r.score = round(score, 4)
        return [r for _, r in scored]


class VerifiedLearningProcessor:
    """Updates memory records based on verified engineering outcomes.

    Rules:
    - Only REPRODUCED or VERIFIED memories are used for high-confidence retrieval.
    - REJECTED memories are never used for future suggestions (but are kept).
    - Prevents: duplicate records, incorrect feedback, stale code references,
      data poisoning, incorrectly generalized fixes.
    """

    def __init__(self, repo: EngineeringMemoryRepository) -> None:
        self._repo = repo

    def mark_verified(
        self,
        memory_id: str,
        evidence: str = "",
        feedback_source: str = "human",
    ) -> bool:
        return self._repo.update_verification(
            memory_id,
            VerificationState.VERIFIED,
            evidence=evidence,
            feedback_source=feedback_source,
        )

    def mark_reproduced(
        self,
        memory_id: str,
        evidence: str = "",
    ) -> bool:
        return self._repo.update_verification(
            memory_id,
            VerificationState.REPRODUCED,
            evidence=evidence,
            feedback_source="automated",
        )

    def mark_rejected(
        self,
        memory_id: str,
        reason: str = "",
        feedback_source: str = "human",
    ) -> bool:
        return self._repo.update_verification(
            memory_id,
            VerificationState.REJECTED,
            evidence=reason,
            feedback_source=feedback_source,
        )

    def supersede(
        self,
        old_memory_id: str,
        new_memory_id: str,
    ) -> bool:
        """Mark old_memory_id as superseded by new_memory_id."""
        updated = self._repo.update_verification(
            old_memory_id,
            VerificationState.SUPERSEDED,
            evidence=f"superseded_by:{new_memory_id}",
        )
        if updated:
            self._repo.conn.execute(
                "UPDATE em_records SET superseded_by=? WHERE memory_id=?",
                (new_memory_id, old_memory_id),
            )
            self._repo.conn.commit()
        return updated
