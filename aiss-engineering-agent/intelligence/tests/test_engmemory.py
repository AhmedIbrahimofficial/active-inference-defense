"""Tests for Part 6 — Engineering Memory."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from intelligence.engmemory.engmemory_models import (
    EngineeringMemoryRecord,
    MemoryCategory,
    VerificationState,
)
from intelligence.engmemory.engineering_memory_repository import EngineeringMemoryRepository
from intelligence.engmemory.memory_indexer import (
    MemoryIndexer,
    MemoryRanker,
    MemoryRetriever,
    VerifiedLearningProcessor,
    normalize_error_signature,
)


@pytest.fixture()
def repo(tmp_path):
    return EngineeringMemoryRepository(db_path=tmp_path / "em_test.db")


def _make_record(
    category: MemoryCategory = MemoryCategory.FAILURE,
    description: str = "test failure in foo",
    source_file: str = "src/foo.py",
    error_sig: str = "",
    verification: VerificationState = VerificationState.UNVERIFIED,
) -> EngineeringMemoryRecord:
    from datetime import UTC, datetime
    now = datetime.now(UTC).isoformat()
    return EngineeringMemoryRecord(
        category=category,
        description=description,
        source_file=source_file,
        error_signature=error_sig,
        verification_state=verification,
        created_at=now,
        updated_at=now,
    )


class TestErrorSignatureNormalization:
    def test_same_error_different_lines_same_sig(self):
        err1 = 'File "src/app.py", line 42, in handler\nAssertionError: 0 != 1'
        err2 = 'File "src/app.py", line 99, in handler\nAssertionError: 0 != 1'
        assert normalize_error_signature(err1) == normalize_error_signature(err2)

    def test_different_errors_different_sig(self):
        err1 = "AssertionError: 0 != 1"
        err2 = "TypeError: cannot compare int with str"
        assert normalize_error_signature(err1) != normalize_error_signature(err2)

    def test_signature_is_16_chars(self):
        sig = normalize_error_signature("SomeError: bad things happened")
        assert len(sig) == 16


class TestEngineeringMemoryRepository:
    def test_save_and_retrieve(self, repo):
        rec = _make_record()
        mid = repo.save(rec)
        fetched = repo.get(mid)
        assert fetched is not None
        assert fetched.description == rec.description

    def test_duplicate_content_hash_prevented(self, repo):
        rec = _make_record(description="unique desc")
        mid1 = repo.save(rec)
        mid2 = repo.save(rec)   # same content → same record
        assert mid1 == mid2

    def test_different_descriptions_saved_separately(self, repo):
        r1 = _make_record(description="failure in module A")
        r2 = _make_record(description="failure in module B")
        mid1 = repo.save(r1)
        mid2 = repo.save(r2)
        assert mid1 != mid2

    def test_verification_update(self, repo):
        mid = repo.save(_make_record())
        result = repo.update_verification(
            mid, VerificationState.VERIFIED, evidence="test passed", feedback_source="human"
        )
        assert result is True
        updated = repo.get(mid)
        assert updated.verification_state == VerificationState.VERIFIED

    def test_verification_history_recorded(self, repo):
        mid = repo.save(_make_record())
        repo.update_verification(mid, VerificationState.REPRODUCED)
        history = repo.conn.execute(
            "SELECT * FROM em_verification_history WHERE memory_id=?", (mid,)
        ).fetchall()
        assert len(history) >= 1

    def test_search_by_error_signature(self, repo):
        rec = _make_record(error_sig="abc12345deadbeef")
        repo.save(rec)
        results = repo.search_by_error_signature("abc12345deadbeef")
        assert len(results) >= 1

    def test_search_by_text(self, repo):
        repo.save(_make_record(description="authentication failure in login module"))
        results = repo.search_by_text("authentication")
        assert len(results) >= 1

    def test_get_verified_filtered(self, repo):
        repo.save(_make_record(verification=VerificationState.VERIFIED))
        repo.save(_make_record(description="unverified", verification=VerificationState.UNVERIFIED))
        verified = repo.get_verified()
        assert all(r.verification_state == VerificationState.VERIFIED for r in verified)

    def test_get_recent(self, repo):
        for i in range(3):
            repo.save(_make_record(description=f"record {i}"))
        recent = repo.get_recent(limit=10)
        assert len(recent) >= 3

    def test_evaluation_report(self, repo):
        repo.save(_make_record(verification=VerificationState.VERIFIED))
        repo.save(_make_record(description="unverified rec"))
        report = repo.evaluate()
        assert report.total_memories >= 2
        assert report.verified_memories >= 1

    def test_quality_score_1_for_all_verified(self, repo):
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        rec = EngineeringMemoryRecord(
            category=MemoryCategory.ROOT_CAUSE,
            description="verified root cause",
            verification_state=VerificationState.VERIFIED,
            created_at=now,
            updated_at=now,
        )
        repo.save(rec)
        report = repo.evaluate()
        assert report.quality_score > 0.5


class TestMemoryRetriever:
    def test_retrieve_by_error_text(self, repo):
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        rec = EngineeringMemoryRecord(
            category=MemoryCategory.FAILURE,
            description="AssertionError in auth",
            error_signature=normalize_error_signature("AssertionError: 0 != 1"),
            created_at=now,
            updated_at=now,
        )
        repo.save(rec)
        results = MemoryRetriever(repo).retrieve(error_text="AssertionError: 0 != 1")
        assert len(results) >= 1

    def test_retrieve_by_source_file(self, repo):
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        repo.save(EngineeringMemoryRecord(
            category=MemoryCategory.FAILURE,
            description="issue in auth.py",
            source_file="src/auth.py",
            created_at=now,
            updated_at=now,
        ))
        results = MemoryRetriever(repo).retrieve(source_file="src/auth.py")
        assert len(results) >= 1


class TestVerifiedLearningProcessor:
    def test_mark_verified(self, repo):
        mid = repo.save(_make_record())
        proc = VerifiedLearningProcessor(repo)
        assert proc.mark_verified(mid, evidence="fix confirmed by test pass")
        rec = repo.get(mid)
        assert rec.verification_state == VerificationState.VERIFIED

    def test_mark_rejected(self, repo):
        mid = repo.save(_make_record())
        proc = VerifiedLearningProcessor(repo)
        proc.mark_rejected(mid, reason="incorrect diagnosis")
        rec = repo.get(mid)
        assert rec.verification_state == VerificationState.REJECTED

    def test_supersede(self, repo):
        from datetime import UTC, datetime
        now = datetime.now(UTC).isoformat()
        old = _make_record(description="old diagnosis")
        new = EngineeringMemoryRecord(
            category=MemoryCategory.ROOT_CAUSE,
            description="new improved diagnosis",
            created_at=now,
            updated_at=now,
        )
        old_id = repo.save(old)
        new_id = repo.save(new)
        proc = VerifiedLearningProcessor(repo)
        proc.supersede(old_id, new_id)
        old_rec = repo.get(old_id)
        assert old_rec.verification_state == VerificationState.SUPERSEDED

    def test_rejected_memory_state_preserved(self, repo):
        """Rejected memories are kept but should not pollute future suggestions."""
        mid = repo.save(_make_record())
        proc = VerifiedLearningProcessor(repo)
        proc.mark_rejected(mid, reason="bad diagnosis")
        rec = repo.get(mid)
        assert rec is not None   # kept, not deleted
        assert rec.verification_state == VerificationState.REJECTED
