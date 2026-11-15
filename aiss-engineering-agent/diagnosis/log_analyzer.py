"""Log analyzer — parses log files and correlates entries with test failures.

Supports plain-text logs and pytest output. Extracts error patterns,
tracebacks, and timestamps. Designed to feed into RootCauseAnalyzer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


# ── Patterns ──────────────────────────────────────────────────────────────

_PYTHON_TB_START = re.compile(r"^Traceback \(most recent call last\):", re.MULTILINE)
_PYTHON_ERROR_LINE = re.compile(r"^([\w.]+Error|[\w.]+Exception|AssertionError): (.+)$", re.MULTILINE)
_PYTEST_FAILED = re.compile(r"FAILED (.+?) - (.+)$", re.MULTILINE)
_PYTEST_ERROR = re.compile(r"ERROR (.+?)(?:\s+-\s+(.+))?$", re.MULTILINE)
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
_FILE_REF = re.compile(r'File "([^"]+)", line (\d+)')
_NODE_JS_ERR = re.compile(r"(TypeError|ReferenceError|SyntaxError|Error): (.+)$", re.MULTILINE)
_AT_FRAME = re.compile(r"^\s+at .+ \((.+):(\d+):\d+\)$", re.MULTILINE)


@dataclass
class LogEntry:
    """A single meaningful entry extracted from a log."""

    line_number: int
    text: str
    entry_type: str  # "error" | "traceback" | "test_failure" | "warning" | "info"
    file_ref: str = ""
    file_line: int = 0
    timestamp: str = ""


@dataclass
class LogAnalysisResult:
    """Result of log analysis."""

    log_source: str
    entries_analyzed: int
    relevant_entries: list[dict] = field(default_factory=list)
    patterns_detected: list[str] = field(default_factory=list)
    error_count: int = 0
    traceback_count: int = 0
    test_failure_count: int = 0
    affected_files: list[str] = field(default_factory=list)


class LogAnalyzer:
    """Analyzes log files and pytest output for failure correlation."""

    def analyze(self, log_path: str) -> LogAnalysisResult:
        """Analyze a log file at *log_path*.

        Accepts any text log — works best with pytest ``-v`` or ``--tb=short``
        output. Falls back gracefully if the file cannot be read.
        """
        path = Path(log_path)
        if not path.exists():
            return LogAnalysisResult(
                log_source=log_path,
                entries_analyzed=0,
                patterns_detected=[f"File not found: {log_path}"],
            )

        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return LogAnalysisResult(
                log_source=log_path,
                entries_analyzed=0,
                patterns_detected=[f"Cannot read file: {exc}"],
            )

        return self.analyze_text(text, source=log_path)

    def analyze_text(self, text: str, source: str = "<text>") -> LogAnalysisResult:
        """Analyze raw log text directly (useful when content is already in memory)."""
        lines = text.splitlines()
        entries: list[LogEntry] = []
        patterns: set[str] = set()
        affected_files: set[str] = set()

        # Pass 1 — scan line by line
        for i, line in enumerate(lines, start=1):
            ts_match = _TIMESTAMP.search(line)
            ts = ts_match.group(0) if ts_match else ""

            if _PYTHON_TB_START.match(line):
                entries.append(LogEntry(i, line, "traceback", timestamp=ts))
                patterns.add("python_traceback")
                continue

            m = _PYTHON_ERROR_LINE.match(line)
            if m:
                entry = LogEntry(i, line, "error", timestamp=ts)
                entries.append(entry)
                patterns.add(f"python_error:{m.group(1)}")
                continue

            m = _PYTEST_FAILED.match(line)
            if m:
                entries.append(LogEntry(i, line, "test_failure", timestamp=ts))
                patterns.add("pytest_failure")
                continue

            m = _PYTEST_ERROR.match(line)
            if m:
                entries.append(LogEntry(i, line, "error", timestamp=ts))
                patterns.add("pytest_error")
                continue

            m = _NODE_JS_ERR.match(line)
            if m:
                entries.append(LogEntry(i, line, "error", timestamp=ts))
                patterns.add(f"node_error:{m.group(1)}")
                continue

        # Pass 2 — collect file references from tracebacks
        for m in _FILE_REF.finditer(text):
            file_path, lineno = m.group(1), int(m.group(2))
            # Only include project-local files (skip stdlib)
            if "site-packages" not in file_path and "lib/python" not in file_path:
                affected_files.add(file_path)
                # Annotate the nearest error entry with the file ref
                for entry in reversed(entries):
                    if entry.file_ref == "":
                        entry.file_ref = file_path
                        entry.file_line = lineno
                        break

        for m in _AT_FRAME.finditer(text):
            file_path = m.group(1)
            if "node_modules" not in file_path:
                affected_files.add(file_path)

        result = LogAnalysisResult(
            log_source=source,
            entries_analyzed=len(lines),
            relevant_entries=[
                {
                    "line": e.line_number,
                    "type": e.entry_type,
                    "text": e.text[:300],
                    "file_ref": e.file_ref,
                    "file_line": e.file_line,
                    "timestamp": e.timestamp,
                }
                for e in entries
            ],
            patterns_detected=sorted(patterns),
            error_count=sum(1 for e in entries if e.entry_type == "error"),
            traceback_count=sum(1 for e in entries if e.entry_type == "traceback"),
            test_failure_count=sum(1 for e in entries if e.entry_type == "test_failure"),
            affected_files=sorted(affected_files),
        )
        return result
