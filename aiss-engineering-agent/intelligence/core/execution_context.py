"""Execution context for a single intelligence operation.

Tracks state, timing, resource usage, and sub-results for one
IntelligenceCore.analyze() call. Immutable after sealing.
"""

from __future__ import annotations

import time
import tracemalloc
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class ExecutionPhase(str, Enum):
    """Lifecycle phases of an intelligence execution."""

    INIT = "init"
    CONTEXT_VALIDATION = "context_validation"
    KNOWLEDGE_BUILD = "knowledge_build"
    REASONING = "reasoning"
    CONFIDENCE_SCORING = "confidence_scoring"
    PERSISTENCE = "persistence"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class PhaseResult:
    """Result of a single execution phase."""

    phase: ExecutionPhase
    started_at: str
    ended_at: str = ""
    duration_ms: int = 0
    success: bool = True
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)


class ExecutionContext:
    """Mutable context for one intelligence operation.

    Usage:
        ctx = ExecutionContext(operation_id="op-123", operation_type="analyze")
        ctx.start_phase(ExecutionPhase.CONTEXT_VALIDATION)
        # ... do work ...
        ctx.end_phase(ExecutionPhase.CONTEXT_VALIDATION, data={"fields": 5})
        summary = ctx.to_dict()
    """

    def __init__(self, operation_id: str, operation_type: str) -> None:
        self.operation_id = operation_id
        self.operation_type = operation_type
        self.started_at: str = datetime.now(UTC).isoformat()
        self.ended_at: str = ""
        self.total_duration_ms: int = 0
        self.peak_memory_kb: int = 0
        self.current_phase: ExecutionPhase = ExecutionPhase.INIT
        self.phase_results: list[PhaseResult] = []
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.metadata: dict[str, Any] = {}
        self._sealed: bool = False

        # Internal timing
        self._start_time: float = time.perf_counter()
        self._phase_start: float = self._start_time
        self._tracemalloc_started: bool = False

    def start_memory_tracking(self) -> None:
        """Start tracemalloc memory tracking."""
        if not self._tracemalloc_started:
            tracemalloc.start()
            self._tracemalloc_started = True

    def stop_memory_tracking(self) -> None:
        """Stop tracemalloc and record peak memory."""
        if self._tracemalloc_started:
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self._tracemalloc_started = False
            self.peak_memory_kb = peak // 1024

    def start_phase(self, phase: ExecutionPhase) -> None:
        """Begin a new execution phase."""
        if self._sealed:
            return
        self.current_phase = phase
        self._phase_start = time.perf_counter()

    def end_phase(
        self,
        phase: ExecutionPhase,
        success: bool = True,
        message: str = "",
        data: dict[str, Any] | None = None,
    ) -> PhaseResult:
        """End the current phase and record its result."""
        now = time.perf_counter()
        duration_ms = int((now - self._phase_start) * 1000)
        result = PhaseResult(
            phase=phase,
            started_at=datetime.now(UTC).isoformat(),
            ended_at=datetime.now(UTC).isoformat(),
            duration_ms=duration_ms,
            success=success,
            message=message,
            data=data or {},
        )
        self.phase_results.append(result)
        return result

    def add_error(self, error: str) -> None:
        """Record a non-fatal error."""
        self.errors.append(error)

    def add_warning(self, warning: str) -> None:
        """Record a warning."""
        self.warnings.append(warning)

    def seal(self, final_phase: ExecutionPhase = ExecutionPhase.COMPLETE) -> None:
        """Finalize this context — no further mutations allowed."""
        if self._sealed:
            return
        self.stop_memory_tracking()
        self.current_phase = final_phase
        self.ended_at = datetime.now(UTC).isoformat()
        self.total_duration_ms = int((time.perf_counter() - self._start_time) * 1000)
        self._sealed = True

    @property
    def is_sealed(self) -> bool:
        return self._sealed

    @property
    def succeeded(self) -> bool:
        return self.current_phase == ExecutionPhase.COMPLETE

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dict (for storage / API responses)."""
        return {
            "operation_id": self.operation_id,
            "operation_type": self.operation_type,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "total_duration_ms": self.total_duration_ms,
            "peak_memory_kb": self.peak_memory_kb,
            "current_phase": self.current_phase.value,
            "succeeded": self.succeeded,
            "phase_results": [
                {
                    "phase": pr.phase.value,
                    "duration_ms": pr.duration_ms,
                    "success": pr.success,
                    "message": pr.message,
                    "data": pr.data,
                }
                for pr in self.phase_results
            ],
            "errors": self.errors,
            "warnings": self.warnings,
            "metadata": self.metadata,
        }
