"""Reasoning engine — orchestrates evidence collection and hypothesis evaluation.

RELIABILITY ENGINEERING FIXES (P1.0 → P1.0-R1):

BUG-2 FIX — Evidence ownership and cross-hypothesis sharing:
  Each rule generates evidence items that BELONG to specific hypotheses.
  Evidence assignment is now explicit via _HYPOTHESIS_EVIDENCE_MAP.
  H:untested_change NO longer inherits test-failure evidence from H:runtime_failure.
  An observation may legitimately relate to multiple hypotheses, but each
  hypothesis only counts the evidence items explicitly assigned to it.

BUG-3 FIX — Contradiction pipeline:
  _assign_contradictions() is called BEFORE bayesian_update().
  For each hypothesis, contradicting evidence is identified from the scorer
  using explicit hypothesis-relevance rules, then assigned to contradicted_by.
  The InferenceEngine contradiction penalty now fires correctly.

BUG-4 FIX (via InferenceEngine/EvidenceAggregator):
  InferenceEngine delegates to EvidenceAggregator which groups by causal_group_id.
  Correlated observations from the same source event share a causal_group_id
  and are discounted via cfg.correlation_discount.

Evidence provenance:
  All Evidence objects now carry source_event_id and causal_group_id.
  R001 and R002 evidence for the SAME event share a causal_group_id
  so they are treated as correlated, not independent.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.context.context_models import EngineeringContext
from intelligence.reasoning.evidence_scorer import (
    DuplicateEvidenceError,
    Evidence,
    EvidenceLink,
    EvidencePolarity,
    EvidenceScorer,
    EvidenceSource,
    EvidenceSourceType,
)
from intelligence.reasoning.hypothesis_engine import Hypothesis, HypothesisEngine
from intelligence.reasoning.inference_engine import InferenceEngine


# ── Evidence ownership map ─────────────────────────────────────────────────
# Maps hypothesis_id → set of EvidenceSource values that legitimately
# support that hypothesis.  This prevents cross-assignment of unrelated
# evidence.  A source CAN appear in multiple hypotheses (legitimate sharing),
# but each hypothesis only gets evidence explicitly listed here.

_HYPOTHESIS_EVIDENCE_MAP: dict[str, set[EvidenceSource]] = {
    "H:runtime_failure": {
        EvidenceSource.RUNTIME_ERROR,
        EvidenceSource.TEST_FAILURE,
    },
    "H:untested_change": {
        EvidenceSource.COVERAGE_GAP,
        # NOTE: test-failure evidence is NOT included here.
        # A modified file with no tests is a distinct concern from
        # the runtime failure that may have already been detected.
    },
    "H:recurring_incident": {
        EvidenceSource.HISTORICAL_INCIDENT,
    },
    "H:healthy_state": {
        EvidenceSource.STATIC_ANALYSIS,
    },
    "H:empty_context": set(),   # no evidence — always INCONCLUSIVE
    "H:unknown": set(),
}

# Contradiction relevance rules:
# Maps hypothesis_id → set of EvidenceSource values whose CONTRADICTING
# items are relevant to this hypothesis.  Only evidence matching BOTH
# the source and the CONTRADICTING polarity will populate contradicted_by.

_HYPOTHESIS_CONTRADICTION_MAP: dict[str, set[EvidenceSource]] = {
    "H:runtime_failure": {
        EvidenceSource.TEST_PASS,    # passing tests contradict failure claim
    },
    "H:untested_change": {
        EvidenceSource.TEST_PASS,    # existing tests passing contradicts "untested"
        EvidenceSource.COVERAGE_GAP, # not applicable if tests exist
    },
    "H:recurring_incident": {
        EvidenceSource.STATIC_ANALYSIS,  # code looks clean
    },
    "H:healthy_state": {
        EvidenceSource.RUNTIME_ERROR,
        EvidenceSource.TEST_FAILURE,
    },
}


# ── ReasoningResult ────────────────────────────────────────────────────────


@dataclass
class ReasoningResult:
    """Output of one full reasoning pass."""

    hypotheses: list[Hypothesis] = field(default_factory=list)
    evidence_count: int = 0
    has_contradictions: bool = False
    uncertainty: float = 1.0
    trace: list[str] = field(default_factory=list)
    supporting_evidence_count: int = 0
    contradicting_evidence_count: int = 0

    def top_hypothesis(self) -> Hypothesis | None:
        return self.hypotheses[0] if self.hypotheses else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "evidence_count": self.evidence_count,
            "has_contradictions": self.has_contradictions,
            "uncertainty": round(self.uncertainty, 4),
            "trace": self.trace,
            "supporting_evidence_count": self.supporting_evidence_count,
            "contradicting_evidence_count": self.contradicting_evidence_count,
        }


# ── ReasoningEngine ────────────────────────────────────────────────────────


class ReasoningEngine:
    """Applies built-in rules and correlation-aware Bayesian updating."""

    def __init__(self, cfg: IntelligenceConfig | None = None) -> None:
        self.cfg = cfg or intelligence_config
        self._inference = InferenceEngine(cfg=cfg)

    # ── Main entry point ───────────────────────────────────────────────

    def reason(
        self,
        context: EngineeringContext,
        knowledge_snapshot: Any | None = None,
    ) -> ReasoningResult:
        """Run a full reasoning pass.  Never raises."""
        trace: list[str] = []
        trace.append(f"ReasoningEngine: starting for context_id={context.context_id}")

        scorer = EvidenceScorer()
        h_engine = HypothesisEngine()

        # Step 1: context facts
        facts = self._build_facts(context)
        trace.append(
            f"Context facts: files={facts['file_count']}, "
            f"functions={facts['function_count']}, "
            f"routes={facts['route_count']}, "
            f"tests={facts['test_count']}, "
            f"runtime_events={facts['event_count']}, "
            f"modified_files={facts['modified_file_count']}"
        )

        # Step 2: rules → evidence (with provenance)
        rules = self._build_rules()
        rule_matches = self._inference.evaluate_rules(rules, facts)
        for match in rule_matches:
            trace.append(f"  {match.trace_entry}")
            if match.matched:
                for ev in match.evidence_generated:
                    try:
                        scorer.add(ev)
                    except DuplicateEvidenceError as e:
                        trace.append(f"  [WARN] {e}")

        # Step 3: generate hypotheses with explicit evidence assignment (BUG-2 fix)
        self._generate_hypotheses(h_engine, scorer, facts, context, trace)

        # Step 4: assign contradictions BEFORE inference (BUG-3 fix)
        self._assign_contradictions(h_engine, scorer, trace)

        # Step 5: correlation-aware Bayesian update (BUG-4 fix via aggregator)
        for hypothesis in h_engine.all_hypotheses:
            inference_result = self._inference.bayesian_update(hypothesis, scorer)
            hypothesis.posterior = inference_result.posterior
            trace.extend(inference_result.trace)

        # Step 6: resolve statuses
        h_engine.resolve_statuses(
            high_threshold=self.cfg.high_confidence_threshold,
            low_threshold=self.cfg.low_confidence_threshold,
            min_evidence=self.cfg.min_evidence_for_conclusion,
        )

        # Step 7: rank and limit
        ranked = h_engine.rank()[: self.cfg.max_hypotheses]

        # Step 8: aggregate uncertainty
        top = ranked[0] if ranked else None
        agg_stats = scorer.aggregate_strength()
        has_contradictions = agg_stats["contradiction_pairs"] > 0

        uncertainty = self._inference.estimate_uncertainty(
            posterior=top.posterior if top else 0.5,
            evidence_count=agg_stats["evidence_count"],
            has_contradictions=has_contradictions,
        )

        top_posterior = top.posterior if top else 0.0
        top_hid = top.hypothesis_id if top else "none"
        trace.append(
            f"Ranked {len(ranked)} hypotheses. "
            f"Top: {top_hid} posterior={top_posterior:.4f}. "
            f"Uncertainty={uncertainty:.4f}. "
            f"Contradictions={'yes' if has_contradictions else 'no'}."
        )

        return ReasoningResult(
            hypotheses=ranked,
            evidence_count=agg_stats["evidence_count"],
            has_contradictions=has_contradictions,
            uncertainty=uncertainty,
            trace=trace,
            supporting_evidence_count=len(scorer.supporting()),
            contradicting_evidence_count=len(scorer.contradicting()),
        )

    # ── Context facts ──────────────────────────────────────────────────

    def _build_facts(self, context: EngineeringContext) -> dict[str, Any]:
        high_sev = [e for e in context.runtime_events if e.severity in ("error", "critical")]
        test_fail = [e for e in context.runtime_events
                     if e.event_type in ("test_failure", "test_error", "test_run_failed")]
        return {
            "file_count": len(context.files),
            "function_count": len(context.functions),
            "route_count": len(context.routes),
            "test_count": len(context.tests),
            "event_count": len(context.runtime_events),
            "modified_file_count": len(context.modified_files),
            "modified_files": context.modified_files,
            "high_severity_events": high_sev,
            "test_failure_events": test_fail,
            "dependencies": context.dependencies,
            "incidents": context.incidents,
            "has_no_files": len(context.files) == 0,
            "has_runtime_errors": len(high_sev) > 0,
            "has_test_failures": len(test_fail) > 0,
            "has_modified_files": len(context.modified_files) > 0,
            "has_incidents": len(context.incidents) > 0,
        }

    # ── Rules (STAGE 1: evidence carries provenance) ───────────────────

    def _build_rules(self) -> list[dict[str, Any]]:
        """Build deterministic IF-THEN rules.

        Evidence provenance (STAGE 1 / BUG-4):
          Events from the same source runtime event share a causal_group_id.
          R001 and R002 for the same event share a group so EvidenceAggregator
          can discount them as correlated rather than treating them as
          independent confirmations.
        """

        def _make_ev(
            eid: str,
            desc: str,
            source: EvidenceSource,
            polarity: EvidencePolarity,
            signal: float,
            source_event_id: str = "",
            causal_group_id: str = "",
        ) -> Evidence:
            return Evidence(
                evidence_id=eid,
                description=desc,
                source=source,
                polarity=polarity,
                raw_signal=signal,
                source_event_id=source_event_id,
                causal_group_id=causal_group_id,
            )

        return [
            {
                "rule_id": "R001",
                "description": "High-severity runtime error present",
                "condition": lambda f: f["has_runtime_errors"],
                # Each event gets a stable group ID derived from its index.
                # If R002 fires for the same event, it will use the same group ID.
                "evidence_factory": lambda f: [
                    _make_ev(
                        eid=f"R001-{i}",
                        desc=f"Runtime error: {ev.message[:60]}",
                        source=EvidenceSource.RUNTIME_ERROR,
                        polarity=EvidencePolarity.SUPPORTING,
                        signal=0.85,
                        source_event_id=f"event-{i}",
                        causal_group_id=f"incident-{i}",
                    )
                    for i, ev in enumerate(f["high_severity_events"])
                ],
            },
            {
                "rule_id": "R002",
                "description": "Test failure event present",
                "condition": lambda f: f["has_test_failures"],
                # test_failure_events may overlap with high_severity_events.
                # We assign the same causal_group_id "incident-{i}" so that
                # R001 + R002 items from the same event are grouped together.
                "evidence_factory": lambda f: [
                    _make_ev(
                        eid=f"R002-{i}",
                        desc=f"Test failure: {ev.message[:60]}",
                        source=EvidenceSource.TEST_FAILURE,
                        polarity=EvidencePolarity.SUPPORTING,
                        signal=0.90,
                        source_event_id=f"event-{i}",
                        causal_group_id=f"incident-{i}",
                    )
                    for i, ev in enumerate(f["test_failure_events"])
                ],
            },
            {
                "rule_id": "R003",
                "description": "Modified file with no associated test",
                "condition": lambda f: f["has_modified_files"] and f["test_count"] == 0,
                "evidence_factory": lambda f: [
                    _make_ev(
                        eid="R003-coverage",
                        desc=f"{f['modified_file_count']} file(s) modified with no test coverage",
                        source=EvidenceSource.COVERAGE_GAP,
                        polarity=EvidencePolarity.SUPPORTING,
                        signal=0.70,
                        causal_group_id="coverage-gap",
                    )
                ],
            },
            {
                "rule_id": "R004",
                "description": "Historical incidents present",
                "condition": lambda f: f["has_incidents"],
                "evidence_factory": lambda f: [
                    _make_ev(
                        eid=f"R004-{i}",
                        desc=f"Historical incident: {inc.description[:60]}",
                        source=EvidenceSource.HISTORICAL_INCIDENT,
                        polarity=EvidencePolarity.SUPPORTING,
                        signal=0.65,
                        causal_group_id=f"incident-hist-{i}",
                    )
                    for i, inc in enumerate(f["incidents"])
                ],
            },
            {
                "rule_id": "R005",
                "description": "No files in context — cannot draw conclusions",
                "condition": lambda f: f["has_no_files"],
                "evidence_factory": lambda f: [
                    _make_ev(
                        eid="R005-empty",
                        desc="Context contains no source files",
                        source=EvidenceSource.STATIC_ANALYSIS,
                        polarity=EvidencePolarity.NEUTRAL,
                        signal=0.0,
                    )
                ],
            },
        ]

    # ── Hypothesis generation (BUG-2 fix) ─────────────────────────────

    def _generate_hypotheses(
        self,
        h_engine: HypothesisEngine,
        scorer: EvidenceScorer,
        facts: dict[str, Any],
        context: EngineeringContext,
        trace: list[str],
    ) -> None:
        """Generate hypotheses with EXPLICIT evidence assignment.

        BUG-2 fix: each hypothesis only receives evidence from sources
        defined in _HYPOTHESIS_EVIDENCE_MAP for that hypothesis.
        H:untested_change does NOT inherit TEST_FAILURE evidence.
        """

        def _collect_ev_ids(hyp_id: str) -> list[str]:
            """Return evidence IDs relevant to this hypothesis."""
            allowed_sources = _HYPOTHESIS_EVIDENCE_MAP.get(hyp_id, set())
            return [
                e.evidence_id for e in scorer.all_evidence
                if e.source in allowed_sources
            ]

        # H1: Runtime failure
        if facts["has_runtime_errors"] or facts["has_test_failures"]:
            ev_ids = _collect_ev_ids("H:runtime_failure")
            h = h_engine.create("H:runtime_failure",
                                 "A runtime or test failure occurred.", prior=0.6)
            h.evidence_ids.extend(ev_ids)
            trace.append(f"Generated H:runtime_failure (prior=0.6, evidence={len(ev_ids)})")

        # H2: Untested change — only coverage-gap evidence (not test failures)
        if facts["has_modified_files"]:
            ev_ids = _collect_ev_ids("H:untested_change")
            h = h_engine.create(
                "H:untested_change",
                f"{facts['modified_file_count']} file(s) modified; "
                "test coverage may be insufficient.",
                prior=0.4,
            )
            h.evidence_ids.extend(ev_ids)
            trace.append(f"Generated H:untested_change (prior=0.4, evidence={len(ev_ids)})")

        # H3: Recurring incident
        if facts["has_incidents"]:
            ev_ids = _collect_ev_ids("H:recurring_incident")
            h = h_engine.create("H:recurring_incident",
                                 "A historical incident pattern may be recurring.", prior=0.35)
            h.evidence_ids.extend(ev_ids)
            trace.append(f"Generated H:recurring_incident (prior=0.35, evidence={len(ev_ids)})")

        # H4: Healthy state (only when no errors/failures)
        if not facts["has_runtime_errors"] and not facts["has_test_failures"]:
            if facts["has_modified_files"]:
                healthy_ev = Evidence(
                    evidence_id="H4-no-failure",
                    description="Files modified but no errors or test failures detected",
                    source=EvidenceSource.STATIC_ANALYSIS,
                    polarity=EvidencePolarity.SUPPORTING,
                    raw_signal=0.65,
                    causal_group_id="healthy-signal",
                )
                try:
                    scorer.add(healthy_ev)
                except DuplicateEvidenceError:
                    pass
            ev_ids = _collect_ev_ids("H:healthy_state")
            h = h_engine.create("H:healthy_state",
                                 "No critical issues detected; system appears healthy.",
                                 prior=0.55)
            h.evidence_ids.extend(ev_ids)
            trace.append(f"Generated H:healthy_state (prior=0.55, evidence={len(ev_ids)})")

        # H5: Empty context
        if facts["has_no_files"]:
            h_engine.create("H:empty_context",
                            "Context contains no source files. Cannot draw conclusions.",
                            prior=0.5)
            trace.append("Generated H:empty_context (always INCONCLUSIVE)")

        # Fallback
        if not h_engine.all_hypotheses:
            h_engine.create("H:unknown",
                            "Insufficient context to generate specific hypotheses.",
                            prior=0.5)
            trace.append("Fallback hypothesis H:unknown generated")

    # ── Contradiction assignment (BUG-3 fix) ──────────────────────────

    def _assign_contradictions(
        self,
        h_engine: HypothesisEngine,
        scorer: EvidenceScorer,
        trace: list[str],
    ) -> None:
        """Populate hypothesis.contradicted_by BEFORE inference.

        BUG-3 fix: contradicted_by was always empty because nothing populated it.
        Now, for each hypothesis, we look for evidence items whose source matches
        the relevant contradiction sources AND whose polarity is CONTRADICTING.

        Only relevant contradictions are applied — unrelated contradicting evidence
        does NOT affect a hypothesis.
        """
        for h in h_engine.all_hypotheses:
            relevant_contra_sources = _HYPOTHESIS_CONTRADICTION_MAP.get(h.hypothesis_id, set())
            if not relevant_contra_sources:
                continue

            contra_ids = [
                ev.evidence_id
                for ev in scorer.contradicting()
                if ev.source in relevant_contra_sources and ev.strength > 0.05
            ]

            if contra_ids:
                h.contradicted_by.extend(contra_ids)
                # Register explicit links for persistence
                for eid in contra_ids:
                    scorer.link(EvidenceLink(
                        evidence_id=eid,
                        hypothesis_id=h.hypothesis_id,
                        direction=EvidencePolarity.CONTRADICTING,
                        relevance=1.0,
                    ))
                trace.append(
                    f"  Contradiction assigned to {h.hypothesis_id}: "
                    f"{contra_ids} (penalty will fire)"
                )
            else:
                trace.append(
                    f"  No relevant contradictions for {h.hypothesis_id}"
                )
