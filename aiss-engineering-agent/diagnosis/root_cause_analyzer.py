"""Root cause analyzer — diagnoses test failures using log analysis,
source context, and the intelligence reasoning layer.

For each failure the analyzer:
1. Extracts error patterns from test output via LogAnalyzer.
2. Looks up affected files in the knowledge graph / inventory bridge.
3. Runs IntelligenceCore.analyze() scoped to the failed context.
4. Returns a DiagnosisResult with ranked suggestions and a confidence score.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from diagnosis.log_analyzer import LogAnalyzer, LogAnalysisResult


@dataclass
class DiagnosisResult:
    """Result of a root cause analysis."""

    failure_id: str
    root_cause: str
    confidence: float
    confidence_band: str
    related_files: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)
    top_hypothesis: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class RootCauseAnalyzer:
    """Analyzes test failures to determine root causes.

    Combines log pattern extraction with the intelligence reasoning layer.
    Can operate in lightweight mode (log-only, no intelligence core) when
    the intelligence subsystem is unavailable.
    """

    def __init__(self, use_intelligence: bool = True) -> None:
        self._log_analyzer = LogAnalyzer()
        self._use_intelligence = use_intelligence

    # ── Public API ─────────────────────────────────────────────────────

    def analyze(
        self,
        test_output: str,
        test_file: str | None = None,
        inventory: Any = None,
    ) -> DiagnosisResult:
        """Analyze a test failure.

        Args:
            test_output:  Raw stdout/stderr from the test run.
            test_file:    Path to the failing test file (optional).
            inventory:    FeatureInventory from the last scan (optional).
                          When supplied, the intelligence layer is used for
                          deeper analysis.

        Returns:
            DiagnosisResult with root_cause, confidence, and suggestions.
        """
        failure_id = str(uuid.uuid4())[:8]

        # Step 1 — log analysis
        log_result = self._log_analyzer.analyze_text(test_output, source=test_file or "<output>")

        related_files = list(log_result.affected_files)
        if test_file and test_file not in related_files:
            related_files.insert(0, test_file)

        suggestions = self._build_suggestions(log_result)
        root_cause = self._summarize_root_cause(log_result)

        # Step 2 — intelligence layer (when inventory is available)
        top_hypothesis: dict[str, Any] | None = None
        confidence = 0.0
        confidence_band = "INSUFFICIENT"

        if self._use_intelligence and inventory is not None:
            try:
                intel = self._run_intelligence(log_result, inventory, test_file)
                confidence = intel.get("confidence", 0.0)
                confidence_band = intel.get("confidence_band", "INSUFFICIENT")
                top_hypothesis = intel.get("top_hypothesis")
                if top_hypothesis:
                    label = top_hypothesis.get("label", "")
                    if label and label not in root_cause:
                        root_cause = f"{root_cause} — {label}"
                    for ev in top_hypothesis.get("evidence_ids", []):
                        hint = f"Evidence: {ev}"
                        if hint not in suggestions:
                            suggestions.append(hint)
            except Exception as exc:
                suggestions.append(f"Intelligence analysis unavailable: {exc}")
        else:
            # Heuristic confidence based on how much we found
            if log_result.error_count > 0 or log_result.traceback_count > 0:
                confidence = 0.4
                confidence_band = "LOW"
            if log_result.test_failure_count > 0 and len(related_files) > 0:
                confidence = 0.6
                confidence_band = "MEDIUM"

        return DiagnosisResult(
            failure_id=failure_id,
            root_cause=root_cause,
            confidence=confidence,
            confidence_band=confidence_band,
            related_files=related_files,
            suggestions=suggestions,
            patterns=log_result.patterns_detected,
            top_hypothesis=top_hypothesis,
            metadata={
                "log_entries": log_result.entries_analyzed,
                "error_count": log_result.error_count,
                "traceback_count": log_result.traceback_count,
                "test_failure_count": log_result.test_failure_count,
            },
        )

    # ── Private helpers ────────────────────────────────────────────────

    @staticmethod
    def _summarize_root_cause(log: LogAnalysisResult) -> str:
        """Derive a human-readable root cause from log patterns."""
        if not log.relevant_entries:
            return "No error patterns detected in test output"

        # Find the first error or test_failure entry
        for entry in log.relevant_entries:
            if entry["type"] in ("error", "test_failure"):
                text = entry["text"]
                file_ref = entry.get("file_ref", "")
                file_line = entry.get("file_line", 0)
                location = f" (at {file_ref}:{file_line})" if file_ref else ""
                return f"{text[:200]}{location}"

        # Fall back to first traceback
        for entry in log.relevant_entries:
            if entry["type"] == "traceback":
                return entry["text"][:200]

        return f"Detected patterns: {', '.join(log.patterns_detected[:5])}"

    @staticmethod
    def _build_suggestions(log: LogAnalysisResult) -> list[str]:
        """Generate actionable suggestions from log patterns."""
        suggestions: list[str] = []
        patterns = set(log.patterns_detected)

        if "python_traceback" in patterns:
            suggestions.append("Review the full traceback — check the innermost frame first")
        if any(p.startswith("python_error:AssertionError") for p in patterns):
            suggestions.append("Assertion failed — verify test expectations match current behaviour")
        if any(p.startswith("python_error:ImportError") or p.startswith("python_error:ModuleNotFoundError") for p in patterns):
            suggestions.append("Import error — check that all dependencies are installed and module paths are correct")
        if any(p.startswith("python_error:AttributeError") for p in patterns):
            suggestions.append("AttributeError — an object is missing an expected attribute; check API changes")
        if any(p.startswith("python_error:TypeError") for p in patterns):
            suggestions.append("TypeError — check function signatures for argument count or type mismatches")
        if "pytest_failure" in patterns:
            suggestions.append("Run the failing test file in isolation with -v to see the full output")
        if any(p.startswith("node_error:") for p in patterns):
            suggestions.append("Node.js error detected — check the browser/Vitest test runner output")

        for f in log.affected_files[:3]:
            suggestions.append(f"Inspect: {f}")

        if not suggestions:
            suggestions.append("No specific pattern matched — review raw test output")

        return suggestions

    def _run_intelligence(
        self,
        log: LogAnalysisResult,
        inventory: Any,
        test_file: str | None,
    ) -> dict[str, Any]:
        """Run IntelligenceCore scoped to the failure context."""
        from intelligence.context.context_models import ContextSource, RuntimeEventContext
        from intelligence.context.inventory_bridge import inventory_to_context
        from intelligence.core.intelligence_core import IntelligenceCore

        # Build a base context from the inventory
        ctx = inventory_to_context(inventory)

        # Inject failure events
        for entry in log.relevant_entries:
            if entry["type"] in ("error", "test_failure", "traceback"):
                ctx.runtime_events.append(
                    RuntimeEventContext(
                        event_type="test_failure" if entry["type"] == "test_failure" else "error",
                        message=entry["text"][:300],
                        file_path=entry.get("file_ref", test_file or ""),
                        line=entry.get("file_line", 0),
                        severity="error",
                        source=ContextSource.CALLER_PROVIDED,
                    )
                )

        ctx.modified_files = log.affected_files[:10]

        core = IntelligenceCore()
        try:
            core.initialize()
            result = core.analyze(ctx.model_dump())
        finally:
            core.shutdown()

        return result
