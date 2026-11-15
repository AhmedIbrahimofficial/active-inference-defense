"""BugsInPy dataset extractor — real dataset acquisition.

BugsInPy is a Python bug benchmark with real bugs from popular projects.
Repository: https://github.com/soarsmu/BugsInPy

Actual structure (verified from cloned repo):
    BugsInPy/
        projects/
            <project>/
                project.info
                bugs/
                    <bug_id>/
                        bug.info          — shell-assignment format metadata
                        bug_patch.txt     — fix patch (unified diff)
                        run_test.sh       — test execution command
                        setup.sh          — project setup script
                        requirements.txt  — project dependencies

bug.info format (shell variable assignments, not JSON):
    python_version="3.x.y"
    buggy_commit_id="<sha>"
    fixed_commit_id="<sha>"
    test_file="<path/to/test.py>"

This extractor:
1. Clones the repository (shallow, depth=1 to minimize download)
2. Reads bug.info for each bug (parses shell assignments)
3. Reads bug_patch.txt for the fix
4. Reads run_test.sh to get test names
5. Normalizes into DatasetRecord objects
6. NEVER executes any code from the downloaded repository
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from datasets.extractor import DatasetExtractor
from datasets.models import (
    DatasetName,
    DatasetQualityReport,
    DatasetRecord,
    QualityStatus,
)

logger = logging.getLogger(__name__)

_REPO_URL = "https://github.com/soarsmu/BugsInPy"


class BugsInPyExtractor(DatasetExtractor):
    """Real BugsInPy dataset extractor."""

    def __init__(self, data_dir: Path) -> None:
        super().__init__(data_dir, DatasetName.BUGSINPY)

    def inspect_source(self) -> dict[str, Any]:
        """Inspect the source before downloading."""
        info: dict[str, Any] = {
            "url": _REPO_URL,
            "estimated_size_mb": 200,
            "license": "MIT",
            "available": True,
            "notes": (
                "Real Python bug benchmark. Contains bugs from Flask, Keras, "
                "Pandas, Scikit-learn, etc. Shallow clone (depth=1) to minimize download."
            ),
        }
        # Check if already cloned
        clone_path = self.raw_dir / "BugsInPy"
        if clone_path.exists() and (clone_path / ".git").exists():
            info["already_downloaded"] = True
        return info

    def download(self, max_size_mb: int = 500) -> Path:
        """Clone BugsInPy repository. Shallow clone to minimize download.

        Never executes any code from the cloned repository.
        """
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        clone_path = self.raw_dir / "BugsInPy"

        if clone_path.exists() and (clone_path / ".git").exists():
            logger.info("BugsInPy already cloned at %s — skipping download", clone_path)
            return clone_path

        # Check disk space
        if not self.check_disk_space(self.raw_dir, required_mb=max_size_mb):
            raise RuntimeError(
                f"Insufficient disk space for BugsInPy clone (need ~{max_size_mb}MB)"
            )

        try:
            import git
            logger.info("Cloning BugsInPy (shallow, depth=1) from %s", _REPO_URL)
            git.Repo.clone_from(
                _REPO_URL,
                str(clone_path),
                depth=1,
                single_branch=True,
            )
            logger.info("BugsInPy cloned successfully to %s", clone_path)
            return clone_path
        except Exception as exc:
            logger.error("Failed to clone BugsInPy: %s", exc)
            raise

    def extract(self, source_path: Path) -> list[DatasetRecord]:
        """Parse BugsInPy repository into DatasetRecord objects.

        Actual structure:
            source_path/projects/<project>/bugs/<bug_id>/bug.info

        Reads bug.info, bug_patch.txt, run_test.sh.
        NEVER executes any code from the repository.
        """
        records: list[DatasetRecord] = []

        projects_dir = source_path / "projects"
        if not projects_dir.exists():
            logger.warning("BugsInPy: projects directory not found at %s", source_path)
            return records

        project_dirs = [p for p in sorted(projects_dir.iterdir())
                        if p.is_dir() and not p.name.startswith(".")]

        for project_dir in project_dirs:
            project_name = project_dir.name
            bugs_dir = project_dir / "bugs"
            if not bugs_dir.exists():
                continue

            for bug_dir in sorted(bugs_dir.iterdir(), key=lambda p: p.name):
                if not bug_dir.is_dir():
                    continue
                try:
                    record = self._extract_one_bug(bug_dir, project_name)
                    if record:
                        records.append(record)
                except Exception as exc:
                    logger.debug(
                        "BugsInPy: error extracting %s/%s: %s",
                        project_name, bug_dir.name, exc,
                    )

        logger.info(
            "BugsInPy: extracted %d records from %d projects",
            len(records), len(project_dirs),
        )
        return records

    @staticmethod
    def _parse_bug_info(text: str) -> dict[str, str]:
        """Parse bug.info shell-assignment format into a dict.

        Format example:
            python_version="3.6.9"
            buggy_commit_id="abc123"
            test_file="test/units/galaxy/test_collection.py"
        """
        result: dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                result[key] = value
        return result

    @staticmethod
    def _parse_test_names(run_test_text: str) -> list[str]:
        """Extract test file/function names from run_test.sh.

        run_test.sh typically contains:
            pytest test/path/to/test.py::TestClass::test_method
        or:
            python -m pytest test/path/to/test.py -k "test_name"
        """
        tests: list[str] = []
        for line in run_test_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Find pytest/python -m pytest invocations
            for token in line.split():
                if "::" in token or (token.endswith(".py") and "test" in token.lower()):
                    tests.append(token)
        return tests[:20]

    def _extract_one_bug(
        self, bug_dir: Path, project_name: str
    ) -> DatasetRecord | None:
        """Extract a single bug into a DatasetRecord.

        Reads bug.info (shell-assignment format), bug_patch.txt, run_test.sh.
        NEVER executes any code.
        """
        # Read bug.info (shell-assignment format, not JSON)
        info_path = bug_dir / "bug.info"
        if not info_path.exists():
            return None

        try:
            bug_info = self._parse_bug_info(
                info_path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError as exc:
            logger.debug("Cannot read bug.info in %s: %s", bug_dir, exc)
            return None

        bug_id = bug_dir.name  # numeric directory name IS the bug id
        commit_before = bug_info.get("buggy_commit_id", "")
        commit_after = bug_info.get("fixed_commit_id", "")

        # Read patch (bug_patch.txt, not buggy_patch.txt)
        patch_text = ""
        for patch_name in ("bug_patch.txt", "buggy_patch.txt"):
            patch_path = bug_dir / patch_name
            if patch_path.exists():
                try:
                    patch_text = patch_path.read_text(encoding="utf-8", errors="replace")
                    break
                except OSError:
                    pass

        # Read test names from run_test.sh
        failing_tests: list[str] = []
        run_test_path = bug_dir / "run_test.sh"
        if run_test_path.exists():
            try:
                run_text = run_test_path.read_text(encoding="utf-8", errors="replace")
                failing_tests = self._parse_test_names(run_text)
            except OSError:
                pass

        # Fallback: use test_file from bug.info
        if not failing_tests and bug_info.get("test_file"):
            failing_tests = [bug_info["test_file"]]

        # Extract changed source files from patch
        source_locations: list[str] = []
        seen: set[str] = set()
        for line in patch_text.splitlines():
            if line.startswith(("--- ", "+++ ")):
                filepath = line[4:].strip()
                # Strip a/ b/ git diff prefixes
                for prefix in ("a/", "b/"):
                    if filepath.startswith(prefix):
                        filepath = filepath[2:]
                if filepath and filepath != "/dev/null" and filepath not in seen:
                    seen.add(filepath)
                    source_locations.append(filepath)

        return DatasetRecord(
            dataset_name=DatasetName.BUGSINPY,
            dataset_version="latest",
            language="python",
            repository=project_name,
            commit_before=commit_before,
            commit_after=commit_after,
            bug_id=f"{project_name}-{bug_id}",
            issue_description=f"{project_name} bug #{bug_id}",
            buggy_source="",   # too large to store inline
            fixed_source="",
            patch=patch_text[:5000],  # cap patch size
            failing_tests=failing_tests[:20],
            passing_tests=[],  # not available in BugsInPy metadata
            execution_logs="",  # not available without running the project
            source_locations=source_locations[:10],
            labels={
                "python_version": bug_info.get("python_version", ""),
                "test_file": bug_info.get("test_file", ""),
            },
            license="MIT",
            provenance=f"bugsinpy_extractor:{project_name}/{bug_id}",
            quality_status=QualityStatus.UNKNOWN,
            is_synthetic=False,
        )

    def extract_and_validate(self, max_records: int = 100) -> tuple[list[DatasetRecord], DatasetQualityReport]:
        """Full extraction pipeline: download → extract → validate.

        Returns (valid_records, quality_report).
        """
        # Download
        clone_path = self.download()

        # Extract
        all_records = self.extract(clone_path)

        # Limit records if requested
        if max_records > 0 and len(all_records) > max_records:
            all_records = all_records[:max_records]
            logger.info("BugsInPy: limited to %d records (of %d total)",
                        max_records, len(all_records))

        # Validate
        valid, report = self.validate(all_records)

        # Save quality report
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = self.reports_dir / "bugsinpy_quality.json"
        report_path.write_text(
            json.dumps(report.model_dump(), indent=2, default=str),
            encoding="utf-8",
        )
        logger.info(
            "BugsInPy quality report: %d/%d valid (score=%.2f)",
            report.valid_records, report.total_records, report.quality_score,
        )
        return valid, report
