"""Tests for the dataset extraction pipeline."""

from __future__ import annotations

import pytest

from datasets.leakage import DataLeakagePrevention
from datasets.manifest import default_manifest, enabled_entries, save_manifest, load_manifest
from datasets.models import DatasetName, DatasetRecord, QualityStatus
from datasets.extractor import DatasetExtractor
from datasets.synthetic import SyntheticIncidentGenerator


class TestManifest:
    def test_default_manifest_has_entries(self):
        entries = default_manifest()
        assert len(entries) >= 7

    def test_enabled_entries_sorted_by_priority(self):
        entries = default_manifest()
        enabled = enabled_entries(entries)
        priorities = [e.priority for e in enabled]
        assert priorities == sorted(priorities)

    def test_bugsinpy_is_highest_priority(self):
        entries = default_manifest()
        enabled = enabled_entries(entries)
        assert enabled[0].dataset_name == DatasetName.BUGSINPY

    def test_optional_datasets_disabled(self):
        entries = default_manifest()
        defects4j = next(e for e in entries if e.dataset_name == DatasetName.DEFECTS4J)
        bigvul = next(e for e in entries if e.dataset_name == DatasetName.BIGVUL)
        assert not defects4j.enabled
        assert not bigvul.enabled

    def test_manifest_save_load(self, tmp_path):
        entries = default_manifest()
        path = tmp_path / "manifest.json"
        save_manifest(entries, path)
        loaded = load_manifest(path)
        assert len(loaded) == len(entries)


class TestSyntheticIncidentGenerator:
    def test_generates_all_incidents(self):
        incidents = SyntheticIncidentGenerator().generate_all()
        assert len(incidents) >= 6

    def test_all_incidents_marked_synthetic(self):
        incidents = SyntheticIncidentGenerator().generate_all()
        assert all(r.is_synthetic for r in incidents)

    def test_undefined_variable_has_nameerror(self):
        rec = SyntheticIncidentGenerator().generate_undefined_variable()
        assert "NameError" in rec.execution_logs
        assert rec.expected_root_cause != ""

    def test_wrong_arguments_has_typeerror(self):
        rec = SyntheticIncidentGenerator().generate_wrong_arguments()
        assert "TypeError" in rec.execution_logs

    def test_broken_import_has_module_not_found(self):
        rec = SyntheticIncidentGenerator().generate_broken_import()
        assert "ModuleNotFoundError" in rec.execution_logs

    def test_configuration_error_has_keyerror(self):
        rec = SyntheticIncidentGenerator().generate_configuration_error()
        assert "KeyError" in rec.execution_logs

    def test_data_flow_problem_has_taint_label(self):
        rec = SyntheticIncidentGenerator().generate_data_flow_problem()
        assert rec.labels.get("taint") is True

    def test_multiple_plausible_causes_has_competing_hypotheses(self):
        rec = SyntheticIncidentGenerator().generate_multiple_plausible_causes()
        assert len(rec.labels.get("competing_hypotheses", [])) >= 2

    def test_all_incidents_have_expected_diagnosis(self):
        incidents = SyntheticIncidentGenerator().generate_all()
        assert all(r.expected_diagnosis != "" for r in incidents)

    def test_all_incidents_have_failing_tests(self):
        incidents = SyntheticIncidentGenerator().generate_all()
        assert all(len(r.failing_tests) >= 1 for r in incidents)


class TestExtractorValidation:
    def test_validate_clean_records(self, tmp_path):
        from datasets.extractor import DatasetExtractor
        extractor = DatasetExtractor(
            data_dir=tmp_path,
            dataset_name=DatasetName.SYNTHETIC,
        )
        recs = SyntheticIncidentGenerator().generate_all()
        valid, report = extractor.validate(recs)
        assert report.total_records == len(recs)
        assert report.valid_records == len(valid)
        assert report.quality_score > 0.5

    def test_validate_detects_duplicates(self, tmp_path):
        from datasets.extractor import DatasetExtractor
        extractor = DatasetExtractor(
            data_dir=tmp_path,
            dataset_name=DatasetName.SYNTHETIC,
        )
        rec = SyntheticIncidentGenerator().generate_undefined_variable()
        recs = [rec, rec.model_copy()]  # duplicate
        valid, report = extractor.validate(recs)
        assert report.duplicate_records >= 1

    def test_quality_report_calculated(self, tmp_path):
        from datasets.extractor import DatasetExtractor
        extractor = DatasetExtractor(
            data_dir=tmp_path,
            dataset_name=DatasetName.SYNTHETIC,
        )
        recs = SyntheticIncidentGenerator().generate_all()
        _, report = extractor.validate(recs)
        assert 0.0 <= report.quality_score <= 1.0
        assert report.dataset_name == "synthetic"


class TestDataLeakagePrevention:
    def _make_records(self, repos: list[str]) -> list[DatasetRecord]:
        return [
            DatasetRecord(
                dataset_name=DatasetName.BUGSINPY,
                language="python",
                repository=repo,
                bug_id=f"bug-{i}",
                buggy_source="x",
                provenance="test",
            )
            for i, repo in enumerate(repos)
        ]

    def test_repository_overlap_detected(self):
        train = self._make_records(["repo_a", "repo_b"])
        test = self._make_records(["repo_b", "repo_c"])
        check = DataLeakagePrevention().check_repository_overlap(train, test)
        assert check.has_leakage
        assert "repo_b" in check.affected_records

    def test_no_overlap_passes(self):
        train = self._make_records(["repo_a", "repo_b"])
        test = self._make_records(["repo_c", "repo_d"])
        check = DataLeakagePrevention().check_repository_overlap(train, test)
        assert not check.has_leakage

    def test_bug_id_overlap_detected(self):
        train = self._make_records(["repo_a"])
        test = self._make_records(["repo_b"])
        # Manually set same bug_id
        test[0] = test[0].model_copy(update={"bug_id": train[0].bug_id})
        check = DataLeakagePrevention().check_bug_id_overlap(train, test)
        assert check.has_leakage

    def test_repository_aware_split_separates_repos(self):
        recs = self._make_records(["repo_a", "repo_b", "repo_c", "repo_d", "repo_e"])
        train, test = DataLeakagePrevention().make_repository_aware_split(recs, test_ratio=0.2)
        train_repos = {r.repository for r in train}
        test_repos = {r.repository for r in test}
        assert train_repos & test_repos == set()

    def test_time_aware_split(self):
        recs = [
            DatasetRecord(
                dataset_name=DatasetName.BUGSINPY,
                language="python",
                repository="repo",
                bug_id=f"bug-{i}",
                commit_before=f"commit_{i:04d}",
                buggy_source="x",
                provenance="test",
            )
            for i in range(10)
        ]
        train, test = DataLeakagePrevention().make_time_aware_split(recs, test_ratio=0.2)
        # Test set should have the most recent commits
        max_train = max(r.commit_before for r in train)
        min_test = min(r.commit_before for r in test)
        assert max_train <= min_test
