"""AISS Intelligence Pipeline — Parts 2–7 integrated facade.

Exposes the full pipeline as a single entry point that the Engineering Agent,
API routes, and monitor can call without knowing internal module layout.

Usage:
    pipeline = IntelligencePipeline()
    result = pipeline.run(
        source_files=["/path/a.py"],
        log_text="FAILED tests/test_foo.py...",
        changed_files=["src/app.py"],
        test_results={...},
    )
"""

from __future__ import annotations

import logging
import time
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class IntelligencePipeline:
    """Full Parts 2–7 pipeline.

    Each stage is optional — if inputs are missing the stage is skipped
    and downstream stages work with what's available. Never raises.
    """

    def run(
        self,
        source_files: list[str] | None = None,
        log_text: str = "",
        changed_files: list[str] | None = None,
        test_results: dict[str, Any] | None = None,
        engineering_context: Any | None = None,
        db_path: Path | None = None,
        repository_id: str = "",
        scan_id: str = "",
    ) -> dict[str, Any]:
        """Execute the full pipeline. Returns a structured result dict."""
        t0 = time.perf_counter()
        analysis_id = str(uuid.uuid4())
        source_files = source_files or []
        changed_files = changed_files or []
        test_results = test_results or {}
        trace: list[str] = []
        warnings: list[str] = []

        result: dict[str, Any] = {
            "analysis_id": analysis_id,
            "status": "incomplete",
            "stage_status": {},    # per-stage: "ok" | "skipped" | "error"
            "stage_errors": {},    # per-stage error details
            "code_intelligence": {},
            "evidence": [],
            "impact": {},
            "root_cause": {},
            "memory_ids": [],
            "decision": {},
            "trace": trace,
            "warnings": warnings,
            "duration_ms": 0,
        }

        def _stage(name: str, fn: Any) -> Any:
            """Execute a pipeline stage with structured error reporting."""
            try:
                ret = fn()
                result["stage_status"][name] = "ok"
                return ret
            except Exception as exc:
                result["stage_status"][name] = "error"
                result["stage_errors"][name] = str(exc)
                warnings.append(f"{name} failed: {exc}")
                logger.warning("%s failed: %s", name, exc)
                return None

        # ── Part 2: Code Intelligence ──────────────────────────────────
        ci_result = None
        if source_files:
            def _p2() -> Any:
                from intelligence.code.code_intelligence_engine import CodeIntelligenceEngine
                ci_engine = CodeIntelligenceEngine()
                ci_result_local = ci_engine.analyze_files(source_files)
                result["code_intelligence"] = ci_result_local.to_summary()
                trace.append(
                    f"P2 Code Intelligence: {ci_result_local.entity_count} entities, "
                    f"{ci_result_local.call_edge_count} call edges, "
                    f"{ci_result_local.error_count} parse errors"
                )
                return ci_result_local
            ci_result = _stage("part2_code", _p2)
        else:
            result["stage_status"]["part2_code"] = "skipped"

        # ── Part 3: Evidence Collection ────────────────────────────────
        evidence_records: list[Any] = []
        if log_text or test_results or changed_files:
            def _p3() -> Any:
                from intelligence.evidence.evidence_collector import EvidenceCollector
                from intelligence.evidence.evidence_correlation import (
                    EvidenceCorrelationEngine,
                    EvidenceQualityChecker,
                    EvidenceReliabilityEvaluator,
                )
                collector = EvidenceCollector()
                ev_records: list[Any] = []

                if log_text:
                    ev_records.extend(collector.collect_from_log_text(
                        log_text, source_id=analysis_id, scan_id=scan_id,
                        analysis_id=analysis_id, repository_id=repository_id))
                if test_results:
                    ev_records.extend(collector.collect_from_test_results(
                        test_results, source_id=analysis_id, scan_id=scan_id,
                        analysis_id=analysis_id, repository_id=repository_id))
                if changed_files:
                    ev_records.extend(collector.collect_from_git_change(
                        changed_files, change_type="modified", source_id=analysis_id,
                        scan_id=scan_id, analysis_id=analysis_id, repository_id=repository_id))

                evaluator = EvidenceReliabilityEvaluator()
                ev_records = evaluator.evaluate_batch(ev_records)
                corr_engine = EvidenceCorrelationEngine()
                corr_result = corr_engine.correlate(ev_records)
                quality_report = EvidenceQualityChecker().check(ev_records)

                result["evidence"] = [r.model_dump() for r in ev_records[:50]]
                result["evidence_quality"] = {
                    "total": quality_report.total_records,
                    "valid": quality_report.valid_records,
                    "duplicates": quality_report.duplicate_records,
                    "quality_score": quality_report.quality_score,
                    "conflicts": len(quality_report.conflicts),
                }
                result["evidence_correlation"] = {
                    "groups": len(corr_result["groups"]),
                    "duplicates": len(corr_result["duplicates"]),
                }
                trace.append(
                    f"P3 Evidence: {len(ev_records)} records, "
                    f"quality={quality_report.quality_score:.2f}, "
                    f"conflicts={len(quality_report.conflicts)}"
                )
                return ev_records
            evidence_records = _stage("part3_evidence", _p3) or []
        else:
            result["stage_status"]["part3_evidence"] = "skipped"

        # ── Part 4: Dependency & Impact ────────────────────────────────
        impact_report = None
        test_plan = None
        risk_report = None
        if (engineering_context or ci_result) and changed_files:
            def _p4() -> Any:
                from intelligence.impact.dependency_graph import (
                    ChangeImpactAnalyzer, ChangeRiskAnalyzer,
                    SelectionEngine, UnifiedDependencyGraph,
                )
                dep_graph = UnifiedDependencyGraph()
                if engineering_context:
                    dep_graph.ingest_engineering_context(engineering_context)
                if ci_result:
                    dep_graph.ingest_code_intelligence(ci_result)

                changed_ids = [
                    n for n, d in dep_graph.graph.nodes(data=True)
                    if d.get("file_path", "") in changed_files
                ]
                if not changed_ids:
                    changed_ids = [f"file:{f}" for f in changed_files
                                   if dep_graph.has_node(f"file:{f}")]

                if changed_ids:
                    impact_rpt = ChangeImpactAnalyzer(dep_graph).analyze(changed_ids)
                    test_pln = SelectionEngine(dep_graph).select(changed_ids, impact_rpt)
                    risk_rpt = ChangeRiskAnalyzer(dep_graph).analyze(changed_ids, impact_rpt, test_pln)
                    result["impact"] = {
                        "changed_entities": len(changed_ids),
                        "direct_dependents": len(impact_rpt.direct_dependents),
                        "transitive_dependents": len(impact_rpt.transitive_dependents),
                        "affected_tests": impact_rpt.affected_tests,
                        "risk_level": risk_rpt.risk_level.value,
                        "risk_score": risk_rpt.risk_score,
                    }
                    trace.append(f"P4 Impact: {impact_rpt.impact_radius} affected, risk={risk_rpt.risk_level.value}")
                    return (impact_rpt, test_pln, risk_rpt)
                else:
                    trace.append("P4 Impact: changed files not in dependency graph")
                    return None
            p4_ret = _stage("part4_impact", _p4)
            if p4_ret:
                impact_report, test_plan, risk_report = p4_ret
        else:
            result["stage_status"]["part4_impact"] = "skipped"
            trace.append(f"P4 Impact: skipped (no context or no changed files)")

        # ── Part 5: Root Cause Reasoning ───────────────────────────────
        rc_report = None
        def _p5() -> Any:
            from intelligence.rootcause.rootcause_engine import RootCauseReasoningEngine
            rc_rpt = RootCauseReasoningEngine().analyze(
                evidence_records=evidence_records,
                changed_files=changed_files,
                test_results=test_results,
                impact_report=impact_report,
            )
            result["root_cause"] = {
                "status": rc_rpt.status.value,
                "confidence": rc_rpt.confidence,
                "top_hypothesis": (
                    rc_rpt.top_hypothesis.description[:200]
                    if rc_rpt.top_hypothesis else None
                ),
                "hypotheses_count": len(rc_rpt.all_hypotheses),
                "experiments_suggested": len(rc_rpt.suggested_experiments),
                "missing_information": rc_rpt.missing_information,
            }
            trace.append(
                f"P5 Root Cause: status={rc_rpt.status.value}, "
                f"confidence={rc_rpt.confidence:.2f}, "
                f"hypotheses={len(rc_rpt.all_hypotheses)}"
            )
            return rc_rpt
        rc_report = _stage("part5_rootcause", _p5)

        # ── Part 6: Engineering Memory ─────────────────────────────────
        memory_ids: list[str] = []
        def _p6() -> Any:
            from intelligence.engmemory.engineering_memory_repository import EngineeringMemoryRepository
            from intelligence.engmemory.memory_indexer import MemoryIndexer, MemoryRetriever
            repo = EngineeringMemoryRepository(db_path=db_path)
            indexer = MemoryIndexer(repo)
            ids: list[str] = []
            if rc_report:
                ids = indexer.index_from_root_cause_report(rc_report)
            query = (rc_report.top_hypothesis.description[:100]
                     if rc_report and rc_report.top_hypothesis else "")
            if query:
                retrieval = MemoryRetriever(repo).retrieve(query_text=query, limit=5)
                result["memory_retrieved"] = [
                    {"id": r.memory_id, "score": r.score, "description": r.description[:100]}
                    for r in retrieval
                ]
            else:
                result["memory_retrieved"] = []
            result["memory_ids"] = ids
            repo.close()
            trace.append(f"P6 Memory: indexed {len(ids)} records")
            return ids
        memory_ids = _stage("part6_memory", _p6) or []

        # ── Part 7: Decision ───────────────────────────────────────────
        def _p7() -> Any:
            from intelligence.decision.decision_engine import DiagnosticDecisionEngine
            if not rc_report:
                return None
            decision_engine = DiagnosticDecisionEngine()
            trace_obj = decision_engine.decide(
                root_cause_report=rc_report,
                evidence_records=evidence_records,
                impact_report=risk_report,
                test_plan=test_plan,
            )
            result["decision"] = {
                "final_action": (
                    trace_obj.final_action.value
                    if trace_obj.final_action else "none"
                ),
                "decisions": [d.to_dict() for d in trace_obj.decisions],
                "reasoning_steps": trace_obj.reasoning_steps,
            }
            trace.append(
                f"P7 Decision: action={trace_obj.final_action.value if trace_obj.final_action else 'none'}, "
                f"{len(trace_obj.decisions)} decisions"
            )
            return trace_obj
        _stage("part7_decision", _p7)

        result["duration_ms"] = int((time.perf_counter() - t0) * 1000)
        # Determine overall status from per-stage results
        error_count = sum(1 for v in result["stage_status"].values() if v == "error")
        ok_count = sum(1 for v in result["stage_status"].values() if v == "ok")
        if ok_count == 0:
            result["status"] = "error"
        elif error_count > 0:
            result["status"] = "partial"
        else:
            result["status"] = "success"
        return result
