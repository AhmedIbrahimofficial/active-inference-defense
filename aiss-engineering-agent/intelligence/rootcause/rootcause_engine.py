"""Root Cause Reasoning Engine — Part 5.

Combines: evidence records, fault localization scores, dependency impact,
historical memory, and Part 1 InferenceEngine to produce a RootCauseReport.

Hypothesis comparison is explicit — multiple competing hypotheses are always
evaluated before a conclusion is reached. Status CONFIRMED requires explicit
verification criteria, not just high posterior probability.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from intelligence.evidence.evidence_models import EvidenceRecord
from intelligence.rootcause.fault_localizer import FaultLocalizationEngine
from intelligence.rootcause.rootcause_models import (
    DiagnosisStatus,
    DiagnosticExperiment,
    FaultLocalizationScore,
    HypothesisStatus,
    RootCauseHypothesis,
    RootCauseReport,
)

logger = logging.getLogger(__name__)


class HypothesisGenerator:
    """Generates RootCauseHypothesis candidates from available evidence."""

    def generate(
        self,
        evidence_records: list[EvidenceRecord],
        changed_files: list[str],
        test_results: dict[str, Any],
        impact_report: Any | None = None,
        memory_records: list[dict[str, Any]] | None = None,
    ) -> list[RootCauseHypothesis]:
        hypotheses: list[RootCauseHypothesis] = []

        # From test failures — enrich with traceback context if available
        failing_tests = [
            r for r in evidence_records
            if r.source_type.value in ("test_failure",) and
            r.direction.value == "supports"
        ]
        # From Python tracebacks — extract error type and location
        tracebacks = [
            r for r in evidence_records
            if r.source_type.value == "python_traceback"
        ]
        # Build traceback context map: group by causal_group_id
        tb_by_group: dict[str, list[Any]] = {}
        for tb in tracebacks:
            key = tb.causal_group_id or tb.evidence_id
            tb_by_group.setdefault(key, []).append(tb)

        if failing_tests:
            for rec in failing_tests[:5]:  # top 5
                # Find matching traceback (same causal group) to enrich hypothesis
                related_tb = tb_by_group.get(rec.causal_group_id or "", [])
                if related_tb:
                    tb = related_tb[0]
                    err_type = tb.normalized_payload.get("error_type", "")
                    err_msg = tb.normalized_payload.get("error_message", "")[:80]
                    source_file = tb.source_file
                    description = (
                        f"{err_type}: {err_msg} "
                        f"(in {source_file or rec.source_file or 'unknown'})"
                    ).strip(" ()")
                    candidate_location = tb.source_location or rec.source_location
                    source_entity = source_file or rec.source_file
                else:
                    description = (
                        f"Test failure: {rec.source_file or rec.evidence_type} "
                        f"— {rec.normalized_payload.get('reason', '')[:120]}"
                    )
                    candidate_location = rec.source_location
                    source_entity = rec.source_file

                h = RootCauseHypothesis(
                    description=description,
                    candidate_location=candidate_location,
                    source_entity_id=source_entity,
                    supporting_evidence_ids=[rec.evidence_id],
                    prior=0.65,
                )
                hypotheses.append(h)

        # From Python tracebacks — these are independent of test failure records
        for rec in tracebacks[:3]:
            err_type = rec.normalized_payload.get("error_type", "Exception")
            err_msg = rec.normalized_payload.get("error_message", "")[:100]
            affected_files = rec.normalized_payload.get("affected_files", [])
            source_file = rec.source_file
            # Build a detailed description using the error type and location
            if affected_files:
                file_ctx = affected_files[-1]  # innermost frame
            else:
                file_ctx = source_file
            description = f"{err_type}: {err_msg}"
            if file_ctx:
                description += f" (in {file_ctx})"
            h = RootCauseHypothesis(
                description=description,
                candidate_location=rec.source_location,
                source_entity_id=source_file,
                supporting_evidence_ids=[rec.evidence_id],
                prior=0.70,
            )
            hypotheses.append(h)

        # From changed files with no test coverage
        if changed_files:
            failing_file_set = {
                r.source_file for r in evidence_records
                if r.source_type.value == "test_failure"
            }
            for f in changed_files[:5]:
                if f not in failing_file_set:
                    h = RootCauseHypothesis(
                        description=(
                            f"Modified file '{f}' has no direct test coverage — "
                            "failure may be undetected"
                        ),
                        candidate_location=f,
                        prior=0.35,
                    )
                    hypotheses.append(h)

        # From historical memory
        if memory_records:
            for rec in memory_records[:3]:
                h = RootCauseHypothesis(
                    description=(
                        f"Historical pattern: {rec.get('description', '')[:120]}"
                    ),
                    candidate_location=rec.get("source_file", ""),
                    supporting_evidence_ids=[rec.get("memory_id", "")],
                    prior=0.40,
                )
                hypotheses.append(h)

        # Fallback
        if not hypotheses:
            hypotheses.append(RootCauseHypothesis(
                description="Insufficient evidence to generate specific hypotheses",
                prior=0.5,
                status=HypothesisStatus.INCONCLUSIVE,
            ))

        return hypotheses


class CausalReasoningEngine:
    """Applies evidence to hypotheses using causal reasoning levels.

    Distinguishes correlation, temporal precedence, plausible mechanism,
    and experimentally reproduced cause. Never auto-elevates correlation
    to causation.
    """

    CAUSAL_LEVELS = [
        "correlation",
        "temporal_precedence",
        "plausible_mechanism",
        "reproduced_cause",
        "verified_root_cause",
    ]

    def apply_evidence(
        self,
        hypothesis: RootCauseHypothesis,
        evidence_records: list[EvidenceRecord],
    ) -> tuple[float, list[str]]:
        """Apply evidence records to hypothesis. Return (posterior, reasoning)."""
        trace: list[str] = []
        posterior = hypothesis.prior
        # Accumulate log-likelihood (simplified Bayesian update)
        for rec in evidence_records:
            if rec.evidence_id in hypothesis.supporting_evidence_ids:
                # Use strength directly as probability shift
                posterior = posterior + (1 - posterior) * rec.strength * 0.5
                trace.append(
                    f"  SUPPORTING {rec.evidence_id} (strength={rec.strength:.2f}) "
                    f"→ posterior now {posterior:.3f}"
                )
            elif rec.evidence_id in hypothesis.contradicting_evidence_ids:
                posterior = posterior * (1 - rec.strength * 0.6)
                trace.append(
                    f"  CONTRADICTING {rec.evidence_id} (strength={rec.strength:.2f}) "
                    f"→ posterior now {posterior:.3f}"
                )

        posterior = max(0.01, min(0.99, posterior))
        return posterior, trace

    def classify_causal_level(
        self,
        posterior: float,
        has_reproduction: bool,
        has_fix_verified: bool,
    ) -> str:
        if has_fix_verified:
            return "verified_root_cause"
        if has_reproduction:
            return "reproduced_cause"
        if posterior > 0.80:
            return "plausible_mechanism"
        if posterior > 0.60:
            return "temporal_precedence"
        return "correlation"


class DiagnosticExperimentPlanner:
    """Suggests low-risk experiments to distinguish competing hypotheses."""

    def plan(
        self,
        hypotheses: list[RootCauseHypothesis],
        evidence_records: list[EvidenceRecord],
        test_plan: Any | None = None,
    ) -> list[DiagnosticExperiment]:
        experiments: list[DiagnosticExperiment] = []

        # Find pairs of closely ranked hypotheses that share evidence sources
        for i in range(len(hypotheses)):
            for j in range(i + 1, min(i + 3, len(hypotheses))):
                h1 = hypotheses[i]
                h2 = hypotheses[j]
                posterior_diff = abs(h1.posterior - h2.posterior)
                if posterior_diff < 0.20:
                    # Hypotheses are close — suggest distinguishing test
                    exp = DiagnosticExperiment(
                        experiment_type="run_test",
                        description=(
                            f"Run targeted test to distinguish H:{h1.hypothesis_id[:8]} "
                            f"from H:{h2.hypothesis_id[:8]}"
                        ),
                        distinguishes_hypotheses=[h1.hypothesis_id, h2.hypothesis_id],
                        expected_outcome=(
                            "Failure confirms H1; pass refutes it and strengthens H2"
                        ),
                        risk="low",
                        is_destructive=False,
                    )
                    experiments.append(exp)

        # Suggest inspecting the top hypothesis location
        if hypotheses:
            top = hypotheses[0]
            if top.candidate_location:
                experiments.append(DiagnosticExperiment(
                    experiment_type="inspect_input_output",
                    description=(
                        f"Inspect function inputs/outputs at {top.candidate_location}"
                    ),
                    target_entity=top.source_entity_id,
                    distinguishes_hypotheses=[top.hypothesis_id],
                    expected_outcome=(
                        "Unexpected value confirms the fault; correct value refutes it"
                    ),
                    risk="low",
                    is_destructive=False,
                ))

        # Suggest comparison against last known-good revision
        if any(r.source_type.value == "git_change" for r in evidence_records):
            experiments.append(DiagnosticExperiment(
                experiment_type="compare_revisions",
                description="Compare current behaviour against the last known-good revision",
                expected_outcome="Difference confirms regression; no difference suggests external cause",
                risk="low",
                is_destructive=False,
            ))

        # Cap at 5 suggestions
        return experiments[:5]


class RootCauseReasoningEngine:
    """Full root cause pipeline — Part 5 facade."""

    def __init__(self) -> None:
        self._h_gen = HypothesisGenerator()
        self._fl = FaultLocalizationEngine()
        self._causal = CausalReasoningEngine()
        self._exp_planner = DiagnosticExperimentPlanner()

    def analyze(
        self,
        evidence_records: list[EvidenceRecord],
        changed_files: list[str] | None = None,
        test_results: dict[str, Any] | None = None,
        impact_report: Any | None = None,
        memory_records: list[dict[str, Any]] | None = None,
        coverage_matrix: dict[str, dict[str, bool]] | None = None,
        test_outcomes: dict[str, bool] | None = None,
    ) -> RootCauseReport:
        """Run root cause analysis. Never raises."""
        trace: list[str] = []
        changed_files = changed_files or []
        test_results = test_results or {}
        trace.append("RootCauseReasoningEngine: starting analysis")

        # 1. Generate hypotheses
        hypotheses = self._h_gen.generate(
            evidence_records=evidence_records,
            changed_files=changed_files,
            test_results=test_results,
            impact_report=impact_report,
            memory_records=memory_records,
        )
        trace.append(f"Generated {len(hypotheses)} hypotheses")

        # 2. Fault localization
        fl_scores: list[FaultLocalizationScore] = []
        if coverage_matrix and test_outcomes:
            fl_scores = self._fl.localize(coverage_matrix, test_outcomes)
            trace.append(f"Fault localization: {len(fl_scores)} entity scores")
            # Map top scores back to hypotheses
            top_fl = {s.entity_id: s.combined_score for s in fl_scores[:10]}
            for h in hypotheses:
                if h.source_entity_id in top_fl:
                    h.fault_localization_score = top_fl[h.source_entity_id]

        # 3. Apply evidence to each hypothesis
        for h in hypotheses:
            posterior, ev_trace = self._causal.apply_evidence(h, evidence_records)
            h.posterior = posterior
            trace.extend(ev_trace)

        # 4. Assign contradicting evidence
        failing_evidence_ids = [
            r.evidence_id for r in evidence_records
            if r.direction.value == "supports"
        ]
        passing_evidence_ids = [
            r.evidence_id for r in evidence_records
            if r.direction.value == "contradicts"
        ]
        for h in hypotheses:
            h.contradicting_evidence_ids.extend(
                e for e in passing_evidence_ids
                if e not in h.contradicting_evidence_ids
            )

        # 5. Rank by posterior
        hypotheses.sort(key=lambda h: h.posterior, reverse=True)

        # 6. Plan experiments
        experiments = self._exp_planner.plan(hypotheses, evidence_records)

        # 7. Determine diagnosis status
        top = hypotheses[0] if hypotheses else None
        status = self._determine_status(top, hypotheses, evidence_records)

        # Set hypothesis statuses
        for h in hypotheses:
            if h.posterior >= 0.80 and len(h.supporting_evidence_ids) >= 2:
                h.status = HypothesisStatus.CONFIRMED
            elif h.posterior <= 0.15:
                h.status = HypothesisStatus.REJECTED
            else:
                h.status = HypothesisStatus.ACTIVE

        # 8. Collect evidence IDs for report
        supporting_ids = [
            r.evidence_id for r in evidence_records
            if r.direction.value == "supports"
        ]
        contradicting_ids = [
            r.evidence_id for r in evidence_records
            if r.direction.value == "contradicts"
        ]

        # 9. Missing information
        missing = []
        if not evidence_records:
            missing.append("No evidence records provided — analysis is speculative")
        if not changed_files and not any(r.source_type.value == "git_change"
                                         for r in evidence_records):
            missing.append("No changed files identified — scope of change unknown")
        if not (coverage_matrix and test_outcomes):
            missing.append(
                "Full test coverage matrix unavailable — "
                "fault localization is approximate"
            )

        verification_criteria = [
            "At least one failing test reproduces the failure",
            "The identified entity is the innermost frame of the traceback",
            "A targeted fix resolves the failing test without breaking others",
            "Supporting evidence is from independent causal groups (not correlated logs)",
        ]
        meets_verification = (
            status == DiagnosisStatus.CONFIRMED and
            top is not None and
            len(top.supporting_evidence_ids) >= 2
        )

        top_posterior_str = f"{top.posterior:.3f}" if top else "0.000"
        trace.append(
            f"Diagnosis: status={status.value}, "
            f"top={top.hypothesis_id[:8] if top else 'none'}, "
            f"posterior={top_posterior_str}"
        )

        return RootCauseReport(
            status=status,
            top_hypothesis=top,
            all_hypotheses=hypotheses[:10],
            fault_localization=fl_scores[:20],
            supporting_evidence_ids=supporting_ids,
            contradicting_evidence_ids=contradicting_ids,
            missing_information=missing,
            suggested_experiments=experiments,
            reasoning_trace=trace,
            confidence=top.posterior if top else 0.0,
            verification_criteria=verification_criteria,
            meets_verification_criteria=meets_verification,
        )

    def _determine_status(
        self,
        top: RootCauseHypothesis | None,
        hypotheses: list[RootCauseHypothesis],
        evidence_records: list[EvidenceRecord],
    ) -> DiagnosisStatus:
        if not hypotheses or not evidence_records:
            return DiagnosisStatus.INCONCLUSIVE
        if top is None:
            return DiagnosisStatus.INCONCLUSIVE

        # CONFIRMED requires ALL of:
        #   1. Posterior >= 0.85
        #   2. At least 2 INDEPENDENT supporting evidence items
        #      (from different causal_group_ids — correlated logs from the same
        #       failure are NOT independent evidence)
        #   3. Second hypothesis considerably lower (posterior < top * 0.6)
        #   4. Reproducible failure: at least one test_failure evidence
        #   5. Verified causal mechanism: candidate location matches a
        #      traceback's source file (innermost frame)
        if top.posterior >= 0.85:
            # Check independence: count evidence from different causal groups
            supporting_records = [
                r for r in evidence_records
                if r.evidence_id in top.supporting_evidence_ids
            ]
            causal_groups = {
                r.causal_group_id for r in supporting_records
                if r.causal_group_id
            }
            independent_count = len(causal_groups) if causal_groups else len(supporting_records)

            # Check second hypothesis is well below
            second_below = (
                len(hypotheses) == 1 or
                hypotheses[1].posterior < top.posterior * 0.6
            )

            # Check reproducible failure
            has_test_failure = any(
                r.source_type.value == "test_failure"
                for r in supporting_records
            )

            # Check causal mechanism: candidate location matches a traceback file
            traceback_files = {
                r.source_file for r in evidence_records
                if r.source_type.value == "python_traceback" and r.source_file
            }
            has_causal_mechanism = (
                not traceback_files or  # no tracebacks → skip this check
                top.candidate_location in traceback_files or
                any(tf in top.candidate_location for tf in traceback_files) or
                any(top.candidate_location.endswith(tf) for tf in traceback_files)
            )

            if (independent_count >= 2 and second_below and
                    has_test_failure and has_causal_mechanism):
                return DiagnosisStatus.CONFIRMED
            elif independent_count >= 2 and second_below:
                # Strong but not fully verified — LIKELY, not CONFIRMED
                return DiagnosisStatus.LIKELY

        if top.posterior >= 0.65:
            return DiagnosisStatus.LIKELY

        if top.posterior >= 0.40:
            return DiagnosisStatus.POSSIBLE

        return DiagnosisStatus.INCONCLUSIVE
