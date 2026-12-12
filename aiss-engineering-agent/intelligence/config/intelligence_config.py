"""Intelligence subsystem configuration.

Separate from AgentConfig so the intelligence layer can be configured
independently without touching Phase A settings.

STAGE 7 changes:
  - Added model_validator enforcing low_confidence_threshold < high_confidence_threshold.
  - Added correlation_discount for STAGE 4 evidence aggregation.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

from pydantic import BaseModel, Field, model_validator


class IntelligenceConfig(BaseModel):
    """Configuration for the AISS intelligence subsystem."""

    # ── Database ────────────────────────────────────────────────────────
    db_path: Path = Field(default_factory=lambda: Path(os.getenv(
        "AISS_DB_PATH",
        str(Path(__file__).resolve().parent.parent.parent / "aiss_engineering.db"),
    )))

    # ── Reasoning ───────────────────────────────────────────────────────
    min_evidence_for_conclusion: int = Field(default=2, ge=1)

    # Confidence thresholds — enforced: low < high via model_validator.
    high_confidence_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    low_confidence_threshold: float = Field(default=0.35, ge=0.0, le=1.0)

    max_hypotheses: int = Field(default=50, ge=1)

    # Contradiction penalty applied to a hypothesis's posterior (0-1).
    contradiction_penalty: float = Field(default=0.4, ge=0.0, le=1.0)

    # Correlation discount d ∈ (0, 1] for causal-group evidence aggregation.
    # d = 1.0 → full independence (Naive Bayes, no discount).
    # d = 0.3 → conservative heuristic (default).
    # NOT a calibrated probability — engineering heuristic.
    correlation_discount: float = Field(default=0.3, gt=0.0, le=1.0)

    # ── Knowledge graph ──────────────────────────────────────────────────
    max_graph_nodes: int = Field(default=10_000, ge=100)

    # Entity type priority for pruning (higher = protected from pruning).
    # Types not listed get priority 0.
    entity_prune_priority: dict[str, int] = Field(default_factory=lambda: {
        "project": 100,
        "module": 90,
        "file": 80,
        "function": 60,
        "route": 70,
        "test": 75,
        "dependency": 50,
        "runtime_event": 30,
        "incident": 40,
        "evidence": 20,
    })

    # ── Resource limits ──────────────────────────────────────────────────
    operation_timeout_seconds: int = Field(default=30, ge=1)
    max_memory_mb: int = Field(default=256, ge=32)

    # ── Learning ─────────────────────────────────────────────────────────
    max_learning_history: int = Field(default=1_000, ge=10)

    # ── Lazy loading ─────────────────────────────────────────────────────
    lazy_init: bool = True

    # ── Logging ──────────────────────────────────────────────────────────
    log_reasoning_traces: bool = True
    log_level: str = "INFO"

    @model_validator(mode="after")
    def _validate_thresholds(self) -> "IntelligenceConfig":
        """Enforce low_confidence_threshold < high_confidence_threshold."""
        if self.low_confidence_threshold >= self.high_confidence_threshold:
            raise ValueError(
                f"low_confidence_threshold ({self.low_confidence_threshold}) must be "
                f"strictly less than high_confidence_threshold ({self.high_confidence_threshold})."
            )
        return self


# Singleton — importable from any module.
intelligence_config: Final[IntelligenceConfig] = IntelligenceConfig()
