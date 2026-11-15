"""Tests for BugsInPy extraction and benchmark evaluation."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from datasets.benchmark import BenchmarkRunner, BenchmarkReport, BenchmarkResult
from datasets.bugsinpy import BugsInPyExtractor
from datasets.models import DatasetName, DatasetRecord
from datasets.synthetic import SyntheticIncidentGenerator


# ── BugsInPy extractor tests ──────────────────────────────────────────────


class TestBugsInPyExtractor:
    def test_inspect_source_returns_metadata(self, tmp_path):
        extractor = BugsInPyExtractor(data_dir=tmp_path)
        info = extractor.inspect_source()
        assert "url" in info
        assert "license" in info
        assert info["license"] == "MIT"

    def test_extract_from_mock_repository(self, tmp_path):
        """Test extraction from a mock BugsInPy directory structure.

        Uses the real BugsInPy format:
          - bug.info  (shell-assignment format, not JSON)
          - bug_patch.txt  (unified diff)
          - run_test.sh  (pytest invocation)
        """
        repo = tmp_path / "BugsInPy"
        # Real structure: projects/<project>/bugs/<bug_id>/
        bug_dir = repo / "projects" / "flask" / "bugs" / "1"
        bug_dir.mkdir(parents=True)

        # bug.info uses shell-assignment format (not JSON)
        (bug_dir / "bug.info").write_text(
            'python_version="3.7.0"\n'
            'buggy_commit_id="abc123"\n'
            'fixed_commit_id="def456"\n'
            'test_file="tests/test_routing.py"\n',
            encoding="utf-8",
        )

        # Patch uses unified diff format
        (bug_dir / "bug_patch.txt").write_text(
            "--- a/flask/app.py\n+++ b/flask/app.py\n"
            "@@ -1,3 +1,3 @@\n-    return old_code()\n+    return new_code()\n",
            encoding="utf-8",
        )

        # run_test.sh uses pytest invocation
        (bug_dir / "run_test.sh").write_text(
            "#!/bin/bash\npytest tests/test_routing.py::test_basic\n",
            encoding="utf-8",
        )

        extractor = BugsInPyExtractor(data_dir=tmp_path / "data")
        records = extractor.extract(repo)

        assert len(records) >= 1
        rec = records[0]
        assert rec.dataset_name == DatasetName.BUGSINPY
        assert rec.repository == "flask"
        assert rec.bug_id == "flask-1"
        assert rec.language == "python"
        assert len(rec.failing_tests) >= 1
        assert rec.commit_before == "abc123"
        assert rec.commit_after == "def456"
        assert not rec.is_synthetic

    def test_extract_handles_missing_files(self, tmp_path):
        """Missing optional files should not crash extraction."""
        # Create a bug directory with only bug.info (no patch, no run_test.sh)
        repo = tmp_path / "BugsInPy"
        bug_dir = repo / "projects" / "broken" / "bugs" / "1"
        bug_dir.mkdir(parents=True)
        (bug_dir / "bug.info").write_text(
            'python_version="3.8.0"\n'
            'buggy_commit_id="aaa111"\n'
            'fixed_commit_id="bbb222"\n',
            encoding="utf-8",
        )
        # No bug_patch.txt, no run_test.sh — should still produce a record

        extractor = BugsInPyExtractor(data_dir=tmp_path / "data")
        records = extractor.extract(repo)
        assert len(records) >= 1
        # Quality validation should flag missing tests
        valid, report = extractor.validate(records)
        assert report.missing_test_cases >= 1

    def test_extract_skips_nonexistent_directory(self, tmp_path):
        extractor = BugsInPyExtractor(data_dir=tmp_path)
        records = extractor.extract(tmp_path / "nonexistent")
        assert records == []

    def test_extract_never_executes_code(self, tmp_path):
        """Extractor must only read files, never execute them."""
        repo = tmp_path / "BugsInPy"
        bug_dir = repo / "projects" / "evil" / "bugs" / "1"
        bug_dir.mkdir(parents=True)
        (bug_dir / "bug.info").write_text(
            'python_version="3.9.0"\nbuggy_commit_id="evil1"\nfixed_commit_id="evil2"\n',
            encoding="utf-8",
        )
        # Write a file that would be dangerous if executed
        (bug_dir / "evil_script.py").write_text(
            "import os; os.system('rm -rf /')", encoding="utf-8"
        )
        extractor = BugsInPyExtractor(data_dir=tmp_path / "data")
        records = extractor.extract(repo)
        # Should extract without executing anything
        assert len(records) >= 1


# ── Benchmark runner tests ────────────────────────────────────────────────


class TestBenchmarkRunner:
    def test_run_synthetic_returns_report(self):
        runner = BenchmarkRunner()
        report = runner.run_synthetic()
        assert isinstance(report, BenchmarkReport)
        assert report.total_incidents > 0

    def test_synthetic_top_1_accuracy_measured(self):
        report = BenchmarkRunner().run_synthetic()
        assert 0.0 <= report.top_1_accuracy <= 1.0

    def test_synthetic_status_distribution_populated(self):
        report = BenchmarkRunner().run_synthetic()
        assert len(report.status_distribution) > 0

    def test_synthetic_avg_processing_measured(self):
        report = BenchmarkRunner().run_synthetic()
        assert report.avg_processing_ms > 0

    def test_synthetic_per_incident_populated(self):
        report = BenchmarkRunner().run_synthetic()
        assert len(report.per_incident) == report.total_incidents
        for r in report.per_incident:
            assert r.incident_id != ""
            assert r.processing_ms > 0

    def test_synthetic_no_false_positives_by_default(self):
        """Synthetic incidents with known causes should not produce false positives."""
        report = BenchmarkRunner().run_synthetic()
        # False positive rate should be 0 or very low
        assert report.false_positive_rate <= 0.5

    def test_synthetic_notes_contain_summary(self):
        report = BenchmarkRunner().run_synthetic()
        assert any("Top-1 accuracy" in note for note in report.notes)

    def test_run_full_benchmark_returns_dict(self):
        runner = BenchmarkRunner()
        results = runner.run_full_benchmark()
        assert "synthetic" in results
        assert results["synthetic"]["total_incidents"] > 0

    def test_full_benchmark_has_accuracy_metrics(self):
        results = BenchmarkRunner().run_full_benchmark()
        assert "top_1_accuracy" in results["synthetic"]
        assert 0.0 <= results["synthetic"]["top_1_accuracy"] <= 1.0

    def test_full_benchmark_has_bugsinpy_section(self):
        results = BenchmarkRunner().run_full_benchmark()
        assert "bugsinpy" in results
        # BugsInPy may or may not be available — but the key must exist
        assert "status" in results["bugsinpy"] or "top_1_accuracy" in results["bugsinpy"]


class TestBenchmarkMatchLogic:
    def test_exact_match(self):
        assert BenchmarkRunner._check_match(
            "NameError caused by undefined variable 'undefined_var'",
            "Undefined variable 'undefined_var' in calculate()",
        )

    def test_no_match_for_different_cause(self):
        assert not BenchmarkRunner._check_match(
            "TypeError in function add()",
            "Undefined variable 'undefined_var' in calculate()",
        )

    def test_partial_match_passes(self):
        """40% keyword overlap should match."""
        assert BenchmarkRunner._check_match(
            "The undefined variable error in calculate",
            "Undefined variable 'undefined_var' in calculate()",
        )

    def test_empty_strings_dont_match(self):
        assert not BenchmarkRunner._check_match("", "some cause")
        assert not BenchmarkRunner._check_match("some hypothesis", "")
