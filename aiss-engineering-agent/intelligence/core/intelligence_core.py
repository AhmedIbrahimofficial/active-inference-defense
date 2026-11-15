"""IntelligenceCore — central coordinator for AISS's native intelligence.

Responsibilities:
- Initialize and wire all intelligence subsystems via dependency injection.
- Accept a validated EngineeringContext and produce an IntelligenceResult.
- Coordinate: context → knowledge → reasoning → confidence → persistence.
- Handle failures without crashing the Engineering Agent.
- Support deterministic execution (same inputs → same outputs).
- Provide lifecycle management.

This is NOT a wrapper around an external AI API.
All reasoning is implemented in pure Python.
"""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Any

from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config
from intelligence.core.execution_context import ExecutionContext, ExecutionPhase
from intelligence.core.lifecycle import Lifecycle, LifecycleState

if TYPE_CHECKING:
    from intelligence.context.context_engine import ContextEngine
    from intelligence.knowledge.knowledge_engine import KnowledgeEngine
    from intelligence.memory.intelligence_memory import IntelligenceMemory
    from intelligence.reasoning.reasoning_engine import ReasoningEngine

logger = logging.getLogger(__name__)


class IntelligenceCoreError(Exception):
    """Raised when the core cannot complete an operation safely."""


class IntelligenceCore:
    """Central coordinator for the AISS intelligence subsystem.

    Uses explicit dependency injection so each subsystem can be swapped in
    tests. When no subsystem is provided the core lazy-initialises defaults.

    Example:
        core = IntelligenceCore()
        core.initialize()
        result = core.analyze(context_dict)
        core.shutdown()
    """

    def __init__(
        self,
        cfg: IntelligenceConfig | None = None,
        context_engine: "ContextEngine | None" = None,
        knowledge_engine: "KnowledgeEngine | None" = None,
        reasoning_engine: "ReasoningEngine | None" = None,
        memory: "IntelligenceMemory | None" = None,
    ) -> None:
        self.cfg: IntelligenceConfig = cfg or intelligence_config
        self._lifecycle = Lifecycle()

        # Subsystems — injected or lazy-initialised.
        self._context_engine: ContextEngine | None = context_engine
        self._knowledge_engine: KnowledgeEngine | None = knowledge_engine
        self._reasoning_engine: ReasoningEngine | None = reasoning_engine
        self._memory: IntelligenceMemory | None = memory

        logger.debug("IntelligenceCore created (state=uninitialized)")

    # ── Lifecycle ──────────────────────────────────────────────────────

    @property
    def state(self) -> LifecycleState:
        return self._lifecycle.state

    @property
    def is_ready(self) -> bool:
        return self._lifecycle.is_ready

    def initialize(self) -> None:
        """Initialize all intelligence subsystems.

        Safe to call multiple times (idempotent when already READY).
        Raises IntelligenceCoreError on failure — the Engineering Agent
        can catch this and continue without intelligence features.
        """
        if self._lifecycle.is_ready:
            return

        self._lifecycle.transition(LifecycleState.INITIALIZING)
        try:
            self._init_subsystems()
            self._lifecycle.transition(LifecycleState.READY)
            logger.info("IntelligenceCore initialized successfully")
        except Exception as exc:
            self._lifecycle.transition(LifecycleState.ERROR)
            raise IntelligenceCoreError(f"Initialization failed: {exc}") from exc

    def shutdown(self) -> None:
        """Shut down all subsystems cleanly."""
        self._lifecycle.shutdown()
        logger.info("IntelligenceCore shut down")

    def _init_subsystems(self) -> None:
        """Lazy-initialise subsystems using default implementations."""
        if self._memory is None:
            from intelligence.memory.intelligence_memory import IntelligenceMemory
            self._memory = IntelligenceMemory(db_path=self.cfg.db_path)
            self._lifecycle.register_shutdown_hook(self._memory.close)

        if self._context_engine is None:
            from intelligence.context.context_engine import ContextEngine
            self._context_engine = ContextEngine(cfg=self.cfg)

        if self._knowledge_engine is None:
            from intelligence.knowledge.knowledge_engine import KnowledgeEngine
            self._knowledge_engine = KnowledgeEngine(cfg=self.cfg)

        if self._reasoning_engine is None:
            from intelligence.reasoning.reasoning_engine import ReasoningEngine
            self._reasoning_engine = ReasoningEngine(cfg=self.cfg)

    # ── Main operation ─────────────────────────────────────────────────

    def analyze(self, raw_context: dict[str, Any]) -> dict[str, Any]:
        """Analyze engineering context and produce a structured result.

        Args:
            raw_context: Unvalidated context dict (from a scan or caller).

        Returns:
            A structured result dict containing:
            - operation_id
            - status: "success" | "inconclusive" | "error"
            - hypotheses: ranked list
            - top_hypothesis: best hypothesis or None
            - confidence: float 0-1
            - confidence_band: "HIGH" | "MEDIUM" | "LOW" | "INSUFFICIENT"
            - reasoning_trace: list of reasoning steps
            - warnings: list of non-fatal issues
            - execution: execution context summary

        Never raises — returns an error result instead.
        """
        if not self._lifecycle.is_ready:
            return self._error_result(
                operation_id=str(uuid.uuid4()),
                message="IntelligenceCore not initialized. Call initialize() first.",
            )

        operation_id = str(uuid.uuid4())
        ctx = ExecutionContext(operation_id=operation_id, operation_type="analyze")
        ctx.start_memory_tracking()

        try:
            return self._run_analyze(raw_context, ctx)
        except Exception as exc:
            logger.exception("Unexpected error during analyze (op=%s)", operation_id)
            ctx.add_error(str(exc))
            ctx.seal(ExecutionPhase.FAILED)
            return self._error_result(operation_id, str(exc), execution=ctx.to_dict())

    def _run_analyze(
        self, raw_context: dict[str, Any], ctx: ExecutionContext
    ) -> dict[str, Any]:
        """Internal analysis pipeline."""
        from intelligence.context.context_engine import ContextValidationError
        from intelligence.reasoning.confidence_engine import ConfidenceBand

        # STAGE 7A: replace assert with explicit guards
        if self._context_engine is None:
            raise IntelligenceCoreError("context_engine not initialized")
        if self._knowledge_engine is None:
            raise IntelligenceCoreError("knowledge_engine not initialized")
        if self._reasoning_engine is None:
            raise IntelligenceCoreError("reasoning_engine not initialized")
        if self._memory is None:
            raise IntelligenceCoreError("memory not initialized")

        # ── Phase 1: Validate context ──────────────────────────────────
        ctx.start_phase(ExecutionPhase.CONTEXT_VALIDATION)
        try:
            eng_context = self._context_engine.validate_and_build(raw_context)
            ctx.end_phase(
                ExecutionPhase.CONTEXT_VALIDATION,
                data={"fields_validated": len(raw_context)},
            )
        except ContextValidationError as exc:
            ctx.end_phase(ExecutionPhase.CONTEXT_VALIDATION, success=False, message=str(exc))
            ctx.seal(ExecutionPhase.FAILED)
            return self._error_result(
                ctx.operation_id, f"Context validation failed: {exc}", execution=ctx.to_dict()
            )

        # ── Phase 2: Build/update knowledge graph ─────────────────────
        ctx.start_phase(ExecutionPhase.KNOWLEDGE_BUILD)
        try:
            kg_snapshot = self._knowledge_engine.ingest(eng_context)
            ctx.end_phase(
                ExecutionPhase.KNOWLEDGE_BUILD,
                data={"nodes": kg_snapshot.node_count, "edges": kg_snapshot.edge_count},
            )
        except Exception as exc:
            logger.warning("Knowledge graph error (op=%s): %s", ctx.operation_id, exc)
            ctx.add_warning(f"Knowledge graph partially built: {exc}")
            kg_snapshot = None
            ctx.end_phase(ExecutionPhase.KNOWLEDGE_BUILD, success=False, message=str(exc))

        # ── Phase 3: Reason ────────────────────────────────────────────
        ctx.start_phase(ExecutionPhase.REASONING)
        reasoning_result = self._reasoning_engine.reason(
            context=eng_context,
            knowledge_snapshot=kg_snapshot,
        )
        ctx.end_phase(
            ExecutionPhase.REASONING,
            data={
                "hypotheses_generated": len(reasoning_result.hypotheses),
                "evidence_items": reasoning_result.evidence_count,
                "trace_steps": len(reasoning_result.trace),
            },
        )

        # ── Phase 4: Confidence scoring ────────────────────────────────
        ctx.start_phase(ExecutionPhase.CONFIDENCE_SCORING)
        from intelligence.reasoning.confidence_engine import ConfidenceEngine
        confidence_engine = ConfidenceEngine(cfg=self.cfg)
        scored = confidence_engine.score(reasoning_result)
        ctx.end_phase(
            ExecutionPhase.CONFIDENCE_SCORING,
            data={"final_confidence": scored.confidence, "band": scored.band.value},
        )

        # ── Phase 5: Persist ───────────────────────────────────────────
        ctx.start_phase(ExecutionPhase.PERSISTENCE)
        try:
            # Collect evidence items and links for persistence (STAGE 7C)
            from intelligence.reasoning.evidence_scorer import EvidenceScorer
            # Build evidence dicts from the reasoning engine's scorer
            # The scorer is not returned from reason(), so we collect from hypotheses
            evidence_items_raw: list[dict[str, Any]] = []
            evidence_links_raw: list[dict[str, Any]] = []
            for h in reasoning_result.hypotheses:
                for eid in h.evidence_ids:
                    evidence_links_raw.append({
                        "evidence_id": eid,
                        "hypothesis_id": h.hypothesis_id,
                        "direction": "supporting",
                        "relevance": 1.0,
                    })
                for eid in h.contradicted_by:
                    evidence_links_raw.append({
                        "evidence_id": eid,
                        "hypothesis_id": h.hypothesis_id,
                        "direction": "contradicting",
                        "relevance": 1.0,
                    })

            rr_dict = reasoning_result.to_dict()
            rr_dict["evidence_items"] = evidence_items_raw
            rr_dict["evidence_links"] = evidence_links_raw

            exec_id = self._memory.save_execution(
                operation_id=ctx.operation_id,
                operation_type=ctx.operation_type,
                context_summary=eng_context.to_summary_dict(),
                reasoning_result=rr_dict,
                scored_result=scored.to_dict(),
            )
            ctx.end_phase(ExecutionPhase.PERSISTENCE, data={"execution_id": exec_id})
        except Exception as exc:
            logger.warning("Persistence error (op=%s): %s", ctx.operation_id, exc)
            ctx.add_warning(f"Result not persisted: {exc}")
            ctx.end_phase(ExecutionPhase.PERSISTENCE, success=False, message=str(exc))

        ctx.seal(ExecutionPhase.COMPLETE)

        # ── Assemble result ────────────────────────────────────────────
        top = reasoning_result.top_hypothesis()
        if scored.band == ConfidenceBand.INSUFFICIENT or not reasoning_result.hypotheses:
            status = "inconclusive"
        else:
            status = "success"

        return {
            "operation_id": ctx.operation_id,
            "status": status,
            "hypotheses": [h.to_dict() for h in reasoning_result.hypotheses],
            "top_hypothesis": top.to_dict() if top else None,
            "confidence": scored.confidence,
            "confidence_band": scored.band.value,
            "reasoning_trace": reasoning_result.trace,
            "warnings": ctx.warnings,
            "execution": ctx.to_dict(),
        }

    # ── Utility ────────────────────────────────────────────────────────

    @staticmethod
    def _error_result(
        operation_id: str,
        message: str = "",
        execution: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "operation_id": operation_id,
            "status": "error",
            "hypotheses": [],
            "top_hypothesis": None,
            "confidence": 0.0,
            "confidence_band": "INSUFFICIENT",
            "reasoning_trace": [],
            "warnings": [],
            "error": message,
            "execution": execution or {},
        }

    def get_status(self) -> dict[str, Any]:
        """Return a summary of the core's current state."""
        return {
            "lifecycle_state": self._lifecycle.state.value,
            "is_ready": self._lifecycle.is_ready,
            "config": {
                "high_confidence_threshold": self.cfg.high_confidence_threshold,
                "low_confidence_threshold": self.cfg.low_confidence_threshold,
                "min_evidence_for_conclusion": self.cfg.min_evidence_for_conclusion,
                "max_hypotheses": self.cfg.max_hypotheses,
                "lazy_init": self.cfg.lazy_init,
            },
        }
