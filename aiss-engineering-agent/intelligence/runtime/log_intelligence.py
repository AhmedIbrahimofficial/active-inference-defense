"""Module 2 — Structured Log Intelligence (Capability B).

Converts raw log text into normalized NormalizedEvent objects.

Design:
  - Every event retains provenance (source, line number, raw_text).
  - Original log records are never destroyed during normalization.
  - Confidence and reliability are set based on the extraction method's
    precision, not invented from whole cloth.
  - We distinguish: Python exception, pytest failure, traceback frame,
    Node.js error, database error, API failure, bare error line,
    and generic log entry.

The existing LogAnalyzer in diagnosis/log_analyzer.py handles high-level
pattern detection.  This module produces the lower-level structured events
that feed the error correlator and root-cause engine.
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from intelligence.runtime.runtime_models import (
    NormalizedEvent,
    ObservationFreshness,
    RuntimeEventCategory,
    RuntimeEventSeverity,
)

logger = logging.getLogger(__name__)


# ── Compiled patterns ─────────────────────────────────────────────────

# Python traceback opener
_RX_TRACEBACK_START = re.compile(r"^Traceback \(most recent call last\):", re.MULTILINE)

# Python exception type on its own line (last line of traceback)
_RX_EXCEPTION_LINE = re.compile(r"^(\w+(?:\.\w+)*(?:Error|Exception|Warning|Fault|Interrupt))\s*:(.*)", re.MULTILINE)

# pytest FAILED / ERROR
_RX_PYTEST_FAILED = re.compile(r"^(FAILED|ERROR)\s+(.+?)(?:\s+-\s+(.+))?$", re.MULTILINE)
# pytest short test-failure summary
_RX_PYTEST_SHORT = re.compile(r"^(\d+) failed", re.MULTILINE)
# pytest ERROR at collection
_RX_PYTEST_COLLECT_ERROR = re.compile(r"^ERROR collecting (.+)$", re.MULTILINE)

# File + line reference (Python traceback frame)
_RX_FILE_LINE = re.compile(r'File "(.+?)", line (\d+),? in (.+)')

# Node.js / JavaScript error
_RX_NODE_ERROR = re.compile(r"(Error|TypeError|ReferenceError|SyntaxError):\s+(.+)", re.MULTILINE)

# Database connection / query errors
_RX_DB_ERROR = re.compile(
    r"(ConnectionRefusedError|OperationalError|DatabaseError|sqlite3\.Error|"
    r"psycopg2\.errors|SQLSTATE|could not connect|connection refused)",
    re.IGNORECASE | re.MULTILINE,
)

# API failures
_RX_API_FAIL = re.compile(
    r"(HTTP\s+\d{3}|status[_ ]code[=:\s]+(\d{3})|HTTPException|"
    r"Request failed|Unprocessable Entity|Internal Server Error)",
    re.IGNORECASE,
)

# Generic WARNING / ERROR log level
_RX_LOG_LEVEL = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{4})?)?[\s|]*"
    r"(?P<level>CRITICAL|ERROR|WARNING|WARN|INFO|DEBUG)\s*[:\s|-]+"
    r"(?P<msg>.+)$",
    re.MULTILINE | re.IGNORECASE,
)

# Monitor event intelligence field (from monitor_events.details.intelligence)
_RX_STAGE_ERROR = re.compile(r"(\w+) failed: (.+)")


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _normalise_error_signature(error_type: str, message: str) -> str:
    """Build a stable error signature for deduplication.

    Strips variable parts (line numbers, memory addresses, file paths,
    timestamps) so that the same logical error produces the same signature
    even when details differ.
    """
    # Remove memory addresses, hex values
    cleaned = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", message)
    # Remove line numbers like "line 42"
    cleaned = re.sub(r"\bline \d+\b", "line N", cleaned)
    # Remove absolute paths — keep basename only
    cleaned = re.sub(r"[/\\][^\s\"']+[/\\]", "PATH/", cleaned)
    # Remove timestamps
    cleaned = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "TS", cleaned)
    # Collapse whitespace
    cleaned = " ".join(cleaned.split())
    # Truncate
    key = f"{error_type}:{cleaned[:120]}"
    return _short_hash(key)


class StructuredLogIntelligence:
    """Converts raw log text into NormalizedEvent objects.

    Call ``process_log_text()`` with the raw output from any source:
    test runners, application logs, monitor events.  Returns a list of
    ``NormalizedEvent`` objects with full provenance.
    """

    def process_log_text(
        self,
        raw_text: str,
        source: str = "",
        source_ref_prefix: str = "",
        component_id: str = "",
        base_timestamp: datetime | None = None,
    ) -> list[NormalizedEvent]:
        """Extract structured events from raw log text.

        Args:
            raw_text: Raw log / test output.
            source: Component / logger that produced the text.
            source_ref_prefix: Prefix for source_ref field (e.g. "log_file:/var/log/aiss.log").
            component_id: Known code component ID, if already resolved.
            base_timestamp: Use this timestamp when log lines have no timestamps.

        Returns:
            Ordered list of NormalizedEvents.
        """
        if not raw_text or not raw_text.strip():
            return []

        events: list[NormalizedEvent] = []
        base_ts = base_timestamp or datetime.now(UTC)

        # 1. Extract Python tracebacks (highest value evidence)
        events.extend(self._extract_tracebacks(raw_text, source, source_ref_prefix, component_id, base_ts))

        # 2. Extract pytest failures (independent of tracebacks)
        events.extend(self._extract_pytest_failures(raw_text, source, source_ref_prefix, component_id, base_ts))

        # 3. Extract Node.js / JS errors
        events.extend(self._extract_node_errors(raw_text, source, source_ref_prefix, component_id, base_ts))

        # 4. Extract database errors
        events.extend(self._extract_db_errors(raw_text, source, source_ref_prefix, component_id, base_ts))

        # 5. Extract API failures
        events.extend(self._extract_api_failures(raw_text, source, source_ref_prefix, component_id, base_ts))

        # 6. Extract structured log-level entries (WARNING / ERROR / CRITICAL)
        events.extend(self._extract_log_level_entries(raw_text, source, source_ref_prefix, component_id, base_ts))

        # Deduplicate by event_id
        seen: set[str] = set()
        deduped: list[NormalizedEvent] = []
        for ev in events:
            if ev.event_id not in seen:
                seen.add(ev.event_id)
                deduped.append(ev)

        return deduped

    # ── Traceback extraction ──────────────────────────────────────────

    def _extract_tracebacks(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        """Extract complete Python tracebacks."""
        events: list[NormalizedEvent] = []
        lines = text.splitlines()

        i = 0
        while i < len(lines):
            if _RX_TRACEBACK_START.match(lines[i]):
                # Collect traceback block until exception line
                tb_lines = [lines[i]]
                j = i + 1
                related_file = ""
                related_function = ""
                related_line_no: int | None = None
                error_type = ""
                error_msg = ""

                while j < len(lines):
                    tb_lines.append(lines[j])
                    # Frame line
                    fm = _RX_FILE_LINE.search(lines[j])
                    if fm:
                        related_file = fm.group(1)
                        try:
                            related_line_no = int(fm.group(2))
                        except ValueError:
                            pass
                        related_function = fm.group(3)

                    # Exception line (end of traceback)
                    em = _RX_EXCEPTION_LINE.match(lines[j])
                    if em:
                        error_type = em.group(1)
                        error_msg = em.group(2).strip()
                        j += 1
                        break
                    j += 1

                traceback_text = "\n".join(tb_lines)
                if not error_type:
                    # Fallback: last non-empty line
                    for ln in reversed(tb_lines):
                        if ln.strip():
                            error_type = "UnknownException"
                            error_msg = ln.strip()[:200]
                            break

                message = f"{error_type}: {error_msg}" if error_type else traceback_text[:200]
                sig = _normalise_error_signature(error_type, error_msg)

                severity = RuntimeEventSeverity.CRITICAL if "Critical" in error_type else RuntimeEventSeverity.ERROR

                # Categorise
                cat = RuntimeEventCategory.EXCEPTION
                if _RX_DB_ERROR.search(error_msg):
                    cat = RuntimeEventCategory.DB_CONNECTION_FAILURE

                now = datetime.now(UTC)
                ev_id = NormalizedEvent.make_event_id(message, now, source or "log")
                events.append(NormalizedEvent(
                    event_id=ev_id,
                    timestamp=now,
                    category=cat,
                    severity=severity,
                    freshness=ObservationFreshness.LIVE,
                    source=source,
                    component_id=component_id,
                    message=message,
                    error_signature=sig,
                    traceback=traceback_text[:8192],
                    error_type=error_type,
                    related_file=related_file,
                    related_function=related_function,
                    related_line=related_line_no,
                    reliability=0.95,  # direct traceback extraction
                    confidence=0.85,
                    source_ref=f"{ref_prefix}:line{i}" if ref_prefix else f"line:{i}",
                    raw_text=traceback_text[:1024],
                ))
                i = j
                continue
            i += 1

        return events

    # ── pytest failure extraction ─────────────────────────────────────

    def _extract_pytest_failures(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for m in _RX_PYTEST_FAILED.finditer(text):
            status = m.group(1)   # FAILED or ERROR
            test_id = m.group(2).strip()
            reason = (m.group(3) or "").strip()
            message = f"pytest {status}: {test_id}"
            if reason:
                message += f" — {reason}"
            sig = _normalise_error_signature(f"pytest_{status.lower()}", test_id)
            cat = RuntimeEventCategory.TEST_FAILURE
            sev = RuntimeEventSeverity.ERROR

            now = datetime.now(UTC)
            ev_id = NormalizedEvent.make_event_id(message, now, source or "pytest")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=now,
                category=cat,
                severity=sev,
                freshness=ObservationFreshness.LIVE,
                source=source or "pytest",
                component_id=component_id,
                message=message,
                error_signature=sig,
                error_type=f"pytest_{status.lower()}",
                reliability=0.98,
                confidence=0.95,
                source_ref=ref_prefix or "pytest_output",
                raw_text=m.group(0)[:512],
            ))

        # pytest collection error
        for m in _RX_PYTEST_COLLECT_ERROR.finditer(text):
            test_file = m.group(1).strip()
            message = f"pytest collection error: {test_file}"
            sig = _normalise_error_signature("pytest_collect_error", test_file)
            now = datetime.now(UTC)
            ev_id = NormalizedEvent.make_event_id(message, now, source or "pytest")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=now,
                category=RuntimeEventCategory.TEST_FAILURE,
                severity=RuntimeEventSeverity.ERROR,
                freshness=ObservationFreshness.LIVE,
                source=source or "pytest",
                component_id=component_id,
                message=message,
                error_signature=sig,
                error_type="pytest_collect_error",
                related_file=test_file,
                reliability=0.98,
                confidence=0.95,
                source_ref=ref_prefix or "pytest_output",
                raw_text=m.group(0)[:512],
            ))

        return events

    # ── Node.js errors ────────────────────────────────────────────────

    def _extract_node_errors(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for m in _RX_NODE_ERROR.finditer(text):
            error_type = m.group(1)
            error_msg = m.group(2).strip()[:300]

            # Skip if this line is part of a Python traceback block:
            # Python tracebacks end with "ExcType: msg" at column 0 preceded by
            # a "File ..." line.  Check 3 lines before the match.
            line_start = text.rfind("\n", 0, m.start()) + 1
            preceding = text[max(0, line_start - 500):line_start]
            if 'File "' in preceding and "Traceback" in preceding:
                continue

            message = f"{error_type}: {error_msg}"
            sig = _normalise_error_signature(error_type, error_msg)
            now = datetime.now(UTC)
            ev_id = NormalizedEvent.make_event_id(message, now, source or "nodejs")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=now,
                category=RuntimeEventCategory.UNHANDLED_ERROR,
                severity=RuntimeEventSeverity.ERROR,
                freshness=ObservationFreshness.LIVE,
                source=source or "nodejs",
                component_id=component_id,
                message=message,
                error_signature=sig,
                error_type=error_type,
                reliability=0.80,
                confidence=0.70,
                source_ref=ref_prefix or "node_log",
                raw_text=m.group(0)[:512],
            ))
        return events

    # ── DB errors ─────────────────────────────────────────────────────

    def _extract_db_errors(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for m in _RX_DB_ERROR.finditer(text):
            # Find the full line
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            if end == -1:
                end = len(text)
            line_text = text[start:end].strip()[:400]

            message = f"DB error: {line_text}"
            sig = _normalise_error_signature("db_error", line_text)
            now = datetime.now(UTC)
            ev_id = NormalizedEvent.make_event_id(message, now, source or "db")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=now,
                category=RuntimeEventCategory.DB_CONNECTION_FAILURE,
                severity=RuntimeEventSeverity.ERROR,
                freshness=ObservationFreshness.LIVE,
                source=source or "db",
                component_id=component_id,
                message=message,
                error_signature=sig,
                error_type="db_error",
                reliability=0.85,
                confidence=0.75,
                source_ref=ref_prefix or "log",
                raw_text=line_text[:512],
            ))
        return events

    # ── API failures ──────────────────────────────────────────────────

    def _extract_api_failures(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for m in _RX_API_FAIL.finditer(text):
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            if end == -1:
                end = len(text)
            line_text = text[start:end].strip()[:400]

            # Extract HTTP status code if present
            status_m = re.search(r"(\d{3})", m.group(0))
            status_code = status_m.group(1) if status_m else "???"
            is_server_error = status_code.startswith("5") or status_code == "???"

            message = f"API failure ({status_code}): {line_text}"
            sig = _normalise_error_signature(f"api_{status_code}", line_text)
            sev = RuntimeEventSeverity.ERROR if is_server_error else RuntimeEventSeverity.WARNING
            now = datetime.now(UTC)
            ev_id = NormalizedEvent.make_event_id(message, now, source or "api")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=now,
                category=RuntimeEventCategory.API_RESPONSE_FAILURE,
                severity=sev,
                freshness=ObservationFreshness.LIVE,
                source=source or "api",
                component_id=component_id,
                message=message,
                error_signature=sig,
                error_type=f"http_{status_code}",
                reliability=0.80,
                confidence=0.70,
                source_ref=ref_prefix or "log",
                raw_text=line_text[:512],
            ))
        return events

    # ── Log-level entries ─────────────────────────────────────────────

    def _extract_log_level_entries(
        self,
        text: str,
        source: str,
        ref_prefix: str,
        component_id: str,
        base_ts: datetime,
    ) -> list[NormalizedEvent]:
        """Extract WARNING / ERROR / CRITICAL structured log lines."""
        events: list[NormalizedEvent] = []
        for m in _RX_LOG_LEVEL.finditer(text):
            level_str = m.group("level").upper()
            if level_str in ("INFO", "DEBUG"):
                continue  # Skip noise

            msg = m.group("msg").strip()[:400]
            ts_str = m.group("ts")
            timestamp = base_ts
            if ts_str:
                try:
                    timestamp = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=UTC)
                except Exception:
                    pass

            level_map = {
                "CRITICAL": RuntimeEventSeverity.CRITICAL,
                "ERROR": RuntimeEventSeverity.ERROR,
                "WARNING": RuntimeEventSeverity.WARNING,
                "WARN": RuntimeEventSeverity.WARNING,
            }
            sev = level_map.get(level_str, RuntimeEventSeverity.WARNING)

            sig = _normalise_error_signature(f"log_{level_str.lower()}", msg)
            ev_id = NormalizedEvent.make_event_id(msg, timestamp, source or "log")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=timestamp,
                category=RuntimeEventCategory.LOG_PATTERN,
                severity=sev,
                freshness=ObservationFreshness.LIVE,
                source=source or "log",
                component_id=component_id,
                message=msg,
                error_signature=sig,
                reliability=0.70,
                confidence=0.60,
                source_ref=ref_prefix or "structured_log",
                raw_text=m.group(0)[:512],
            ))
        return events

    # ── Monitor event ingestion ───────────────────────────────────────

    def process_monitor_event(self, monitor_event: dict[str, Any]) -> list[NormalizedEvent]:
        """Convert a monitor_events SQLite row into NormalizedEvents.

        The monitor already performs test execution and stores results in
        ``details``.  This method extracts runtime-intelligence-relevant
        events from that JSON payload without re-running the monitor.
        """
        events: list[NormalizedEvent] = []
        event_type = monitor_event.get("event_type", "")
        details = monitor_event.get("details", {})
        if isinstance(details, str):
            import json
            try:
                details = json.loads(details)
            except Exception:
                details = {}

        source_ref = f"monitor_event:{monitor_event.get('id', '?')}"
        ts_str = monitor_event.get("timestamp", "")
        try:
            base_ts = datetime.fromisoformat(ts_str).replace(tzinfo=UTC)
        except Exception:
            base_ts = datetime.now(UTC)

        if event_type == "incremental_scan":
            # Test results
            test_results = details.get("test_results", {}) or monitor_event.get("test_results", {})
            if isinstance(test_results, str):
                import json
                try:
                    test_results = json.loads(test_results)
                except Exception:
                    test_results = {}

            for tf in (test_results.get("test_files") or []):
                if isinstance(tf, dict) and tf.get("status") == "failed":
                    output = tf.get("output_preview", "")
                    if output:
                        events.extend(self.process_log_text(
                            output,
                            source=f"monitor/test/{tf.get('file', '?')}",
                            source_ref_prefix=source_ref,
                            base_timestamp=base_ts,
                        ))

            # Intelligence stage errors
            intel = details.get("intelligence", {})
            if isinstance(intel, dict):
                for stage_name, stage_error in (intel.get("stage_errors") or {}).items():
                    msg = f"Pipeline stage '{stage_name}' failed: {stage_error}"
                    sig = _normalise_error_signature(f"pipeline_{stage_name}", stage_error)
                    ev_id = NormalizedEvent.make_event_id(msg, base_ts, "intelligence_pipeline")
                    events.append(NormalizedEvent(
                        event_id=ev_id,
                        timestamp=base_ts,
                        category=RuntimeEventCategory.BACKGROUND_JOB_FAILURE,
                        severity=RuntimeEventSeverity.ERROR,
                        freshness=ObservationFreshness.STALE,
                        source="intelligence_pipeline",
                        message=msg,
                        error_signature=sig,
                        reliability=0.90,
                        confidence=0.85,
                        source_ref=source_ref,
                        raw_text=msg[:512],
                    ))

        elif event_type == "watcher_error":
            error_msg = details.get("error", "unknown watcher error")
            msg = f"File watcher error: {error_msg}"
            sig = _normalise_error_signature("watcher_error", error_msg)
            ev_id = NormalizedEvent.make_event_id(msg, base_ts, "monitor")
            events.append(NormalizedEvent(
                event_id=ev_id,
                timestamp=base_ts,
                category=RuntimeEventCategory.BACKGROUND_JOB_FAILURE,
                severity=RuntimeEventSeverity.ERROR,
                freshness=ObservationFreshness.STALE,
                source="monitor",
                message=msg,
                error_signature=sig,
                reliability=0.95,
                confidence=0.90,
                source_ref=source_ref,
                raw_text=msg[:512],
            ))

        return events
