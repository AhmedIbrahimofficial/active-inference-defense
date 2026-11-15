"""Evidence collector and normalizer — Part 3.

Accepts raw evidence from multiple sources and normalizes them into
EvidenceRecord instances. Never discards raw content.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

from intelligence.evidence.evidence_models import (
    EvidenceDirection,
    EvidenceRecord,
    EvidenceReliability,
    EvidenceSourceType,
)

logger = logging.getLogger(__name__)

# Regex patterns for log/traceback extraction
_PY_TRACEBACK = re.compile(r"Traceback \(most recent call last\)", re.MULTILINE)
_PY_ERROR_LINE = re.compile(
    r"^(\w[\w.]*Error|Exception|Warning):\s*(.+)$", re.MULTILINE
)
_PY_BARE_ERROR = re.compile(
    r"^(\w[\w.]*(?:Error|Exception|Warning)):\s*(.+)$", re.MULTILINE
)
_PY_FILE_LINE = re.compile(r'File "([^"]+)", line (\d+)', re.MULTILINE)
_PYTEST_FAIL = re.compile(r"FAILED\s+([\w/.::-]+)\s*-\s*(.+)", re.MULTILINE)
_PYTEST_ERROR = re.compile(r"ERROR\s+([\w/.::-]+)\s*-\s*(.+)", re.MULTILINE)
_NODEJS_ERR = re.compile(r"(TypeError|ReferenceError|SyntaxError|Error):\s*(.+)", re.MULTILINE)
_NODEJS_AT = re.compile(r"at\s+[\w.<>]+\s+\(([^)]+):(\d+):\d+\)", re.MULTILINE)


class EvidenceCollector:
    """Normalizes raw engineering signals into EvidenceRecord objects."""

    def collect_from_log_text(
        self,
        log_text: str,
        source_id: str = "",
        scan_id: str = "",
        analysis_id: str = "",
        repository_id: str = "",
        language: str = "python",
    ) -> list[EvidenceRecord]:
        """Parse a log/output string and extract EvidenceRecord objects."""
        records: list[EvidenceRecord] = []
        now = datetime.now(UTC).isoformat()

        if language == "python":
            records.extend(self._extract_python_errors(
                log_text, source_id, scan_id, analysis_id, repository_id, now
            ))
            records.extend(self._extract_pytest_failures(
                log_text, source_id, scan_id, analysis_id, repository_id, now
            ))
            # Also catch bare error lines not inside a full traceback block
            if not any(r.source_type == EvidenceSourceType.PYTHON_TRACEBACK for r in records):
                records.extend(self._extract_bare_python_errors(
                    log_text, source_id, scan_id, analysis_id, repository_id, now
                ))
        elif language in ("javascript", "typescript", "nodejs"):
            records.extend(self._extract_nodejs_errors(
                log_text, source_id, scan_id, analysis_id, repository_id, now
            ))

        return records

    def collect_from_test_results(
        self,
        test_results: dict[str, Any],
        source_id: str = "",
        scan_id: str = "",
        analysis_id: str = "",
        repository_id: str = "",
    ) -> list[EvidenceRecord]:
        """Convert a test_results dict (from monitor or runner) into EvidenceRecords."""
        records: list[EvidenceRecord] = []
        now = datetime.now(UTC).isoformat()

        for tf in test_results.get("test_files", []):
            if not isinstance(tf, dict):
                continue
            status = tf.get("status", "")
            test_file = tf.get("file", "")
            output = tf.get("output_preview", "")

            if status == "failed":
                rec = EvidenceRecord(
                    source_event_id=source_id,
                    scan_id=scan_id,
                    analysis_id=analysis_id,
                    repository_id=repository_id,
                    source_type=EvidenceSourceType.TEST_FAILURE,
                    evidence_type="test_failure",
                    source_file=test_file,
                    source_location=test_file,
                    observed_at=now,
                    collected_at=now,
                    causal_group_id=source_id or test_file,
                    direction=EvidenceDirection.SUPPORTS,
                    reliability=EvidenceReliability.HIGH,
                    strength=0.85,
                    provenance="test_runner_results",
                    raw_reference=output[:500],
                    normalized_payload={
                        "file": test_file,
                        "status": status,
                        "output": output[:200],
                    },
                )
                rec.compute_content_hash()
                records.append(rec)

            elif status == "passed":
                rec = EvidenceRecord(
                    source_event_id=source_id,
                    scan_id=scan_id,
                    analysis_id=analysis_id,
                    repository_id=repository_id,
                    source_type=EvidenceSourceType.TEST_PASS,
                    evidence_type="test_pass",
                    source_file=test_file,
                    observed_at=now,
                    collected_at=now,
                    causal_group_id=source_id or test_file,
                    direction=EvidenceDirection.CONTRADICTS,
                    reliability=EvidenceReliability.HIGH,
                    strength=0.70,
                    provenance="test_runner_results",
                    raw_reference="",
                    normalized_payload={"file": test_file, "status": status},
                )
                rec.compute_content_hash()
                records.append(rec)

        return records

    def collect_from_git_change(
        self,
        changed_files: list[str],
        change_type: str = "modified",
        source_id: str = "",
        scan_id: str = "",
        analysis_id: str = "",
        repository_id: str = "",
    ) -> list[EvidenceRecord]:
        """Create evidence records for git/file system changes."""
        records: list[EvidenceRecord] = []
        now = datetime.now(UTC).isoformat()
        for f in changed_files:
            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.GIT_CHANGE,
                evidence_type=f"file_{change_type}",
                source_file=f,
                source_location=f,
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or f,
                direction=EvidenceDirection.NEUTRAL,
                reliability=EvidenceReliability.HIGH,
                strength=0.6,
                provenance="file_monitor",
                raw_reference=f,
                normalized_payload={"file": f, "change_type": change_type},
            )
            rec.compute_content_hash()
            records.append(rec)
        return records

    def collect_from_static_analysis(
        self,
        findings: list[dict[str, Any]],
        tool: str = "unknown",
        source_id: str = "",
        scan_id: str = "",
        analysis_id: str = "",
        repository_id: str = "",
    ) -> list[EvidenceRecord]:
        """Normalize static analysis findings (ruff, semgrep, etc.)."""
        records: list[EvidenceRecord] = []
        now = datetime.now(UTC).isoformat()
        for finding in findings:
            severity = finding.get("severity", "medium").lower()
            strength = {"high": 0.80, "medium": 0.60, "low": 0.40, "error": 0.85}.get(
                severity, 0.5
            )
            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.STATIC_ANALYSIS,
                evidence_type=f"static_{finding.get('type', 'issue')}",
                source_file=finding.get("file", ""),
                source_location=f"{finding.get('file', '')}:{finding.get('line', '')}",
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or finding.get("file", ""),
                direction=EvidenceDirection.SUPPORTS,
                reliability=EvidenceReliability.MEDIUM,
                strength=strength,
                provenance=f"static_analysis:{tool}",
                raw_reference=str(finding),
                normalized_payload=finding,
            )
            rec.compute_content_hash()
            records.append(rec)
        return records

    # ── Python extraction helpers ──────────────────────────────────────

    def _extract_python_errors(
        self, text: str, source_id: str, scan_id: str, analysis_id: str,
        repository_id: str, now: str,
    ) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        # Find tracebacks
        for m in _PY_TRACEBACK.finditer(text):
            block_start = m.start()
            block_end = min(block_start + 2000, len(text))
            block = text[block_start:block_end]
            # Find error type
            err_match = _PY_ERROR_LINE.search(block)
            err_type = err_match.group(1) if err_match else "Exception"
            err_msg = err_match.group(2)[:200] if err_match else ""
            # Find source file
            file_matches = _PY_FILE_LINE.findall(block)
            source_file = file_matches[-1][0] if file_matches else ""
            source_line = file_matches[-1][1] if file_matches else ""

            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.PYTHON_TRACEBACK,
                evidence_type=f"python_{err_type.lower()}",
                source_file=source_file,
                source_location=f"{source_file}:{source_line}",
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or source_file,
                direction=EvidenceDirection.SUPPORTS,
                reliability=EvidenceReliability.HIGH,
                strength=0.85,
                provenance="log_parser",
                raw_reference=block[:500],
                normalized_payload={
                    "error_type": err_type,
                    "error_message": err_msg,
                    "source_file": source_file,
                    "source_line": source_line,
                    "affected_files": [f for f, _ in file_matches],
                },
            )
            rec.compute_content_hash()
            records.append(rec)
        return records

    def _extract_pytest_failures(
        self, text: str, source_id: str, scan_id: str, analysis_id: str,
        repository_id: str, now: str,
    ) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        for m in list(_PYTEST_FAIL.finditer(text)) + list(_PYTEST_ERROR.finditer(text)):
            test_id = m.group(1)
            reason = m.group(2)[:200]
            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.TEST_FAILURE,
                evidence_type="pytest_failure",
                source_file=test_id.split("::")[0],
                source_location=test_id,
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or test_id,
                direction=EvidenceDirection.SUPPORTS,
                reliability=EvidenceReliability.HIGH,
                strength=0.90,
                provenance="log_parser:pytest",
                raw_reference=m.group(0)[:300],
                normalized_payload={"test_id": test_id, "reason": reason},
            )
            rec.compute_content_hash()
            records.append(rec)
        return records

    def _extract_bare_python_errors(
        self, text: str, source_id: str, scan_id: str, analysis_id: str,
        repository_id: str, now: str,
    ) -> list[EvidenceRecord]:
        """Extract bare Python error lines not preceded by a full traceback.

        Handles log text like:
            NameError: name 'undefined_var' is not defined
            TypeError: add() takes 2 positional arguments but 3 were given
            ModuleNotFoundError: No module named 'nonexistent_module'
        """
        records: list[EvidenceRecord] = []
        for m in _PY_BARE_ERROR.finditer(text):
            err_type = m.group(1)
            err_msg = m.group(2).strip()[:200]
            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.PYTHON_TRACEBACK,
                evidence_type=f"python_{err_type.lower()}",
                source_file="",
                source_location="",
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or err_type,
                direction=EvidenceDirection.SUPPORTS,
                reliability=EvidenceReliability.MEDIUM,  # less reliable without traceback
                strength=0.75,
                provenance="log_parser:bare_error",
                raw_reference=m.group(0)[:300],
                normalized_payload={
                    "error_type": err_type,
                    "error_message": err_msg,
                    "source_file": "",
                    "source_line": "",
                    "affected_files": [],
                },
            )
            rec.compute_content_hash()
            records.append(rec)
        return records

    def _extract_nodejs_errors(
        self, text: str, source_id: str, scan_id: str, analysis_id: str,
        repository_id: str, now: str,
    ) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        for m in _NODEJS_ERR.finditer(text):
            err_type = m.group(1)
            err_msg = m.group(2)[:200]
            block = text[m.start():min(m.start() + 1000, len(text))]
            at_matches = _NODEJS_AT.findall(block)
            source_file = at_matches[0][0] if at_matches else ""

            rec = EvidenceRecord(
                source_event_id=source_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                repository_id=repository_id,
                source_type=EvidenceSourceType.NODEJS_ERROR,
                evidence_type=f"nodejs_{err_type.lower()}",
                source_file=source_file,
                source_location=f"{source_file}:{at_matches[0][1]}" if at_matches else "",
                observed_at=now,
                collected_at=now,
                causal_group_id=source_id or source_file,
                direction=EvidenceDirection.SUPPORTS,
                reliability=EvidenceReliability.HIGH,
                strength=0.80,
                provenance="log_parser:nodejs",
                raw_reference=m.group(0)[:400],
                normalized_payload={
                    "error_type": err_type,
                    "error_message": err_msg,
                    "source_file": source_file,
                    "frames": at_matches[:5],
                },
            )
            rec.compute_content_hash()
            records.append(rec)
        return records
