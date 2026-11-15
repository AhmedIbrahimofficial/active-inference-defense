"""Learning infrastructure models for P1.0.

P1.0 implements:
- Feedback models (capture human/automated corrections)
- Historical result ingestion (store past executions for future evaluation)
- Evaluation datasets (labelled samples for measuring reasoning quality)
- Model version metadata (track which reasoning configuration was used)
- Learning event records (audit log of all learning-relevant events)

What P1.0 does NOT implement:
- Automatic model training
- Self-modifying code
- Online weight updates
- Any form of neural network training

The data collected here is the foundation for future supervised evaluation
and offline learning experiments in P1.1+.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class FeedbackPolarity(str, Enum):
    CORRECT = "correct"          # The system's conclusion was right
    INCORRECT = "incorrect"      # The system's conclusion was wrong
    PARTIALLY_CORRECT = "partial"
    UNKNOWN = "unknown"


class LearningEventType(str, Enum):
    FEEDBACK_RECEIVED = "feedback_received"
    RESULT_INGESTED = "result_ingested"
    EVALUATION_RUN = "evaluation_run"
    DATASET_UPDATED = "dataset_updated"
    MODEL_VERSION_RECORDED = "model_version_recorded"


class FeedbackRecord(BaseModel):
    """A single piece of human or automated feedback on an intelligence result."""

    feedback_id: str
    operation_id: str                   # The IntelligenceCore operation this applies to
    polarity: FeedbackPolarity = FeedbackPolarity.UNKNOWN
    correct_hypothesis_id: str = ""     # What the correct conclusion was, if known
    notes: str = ""
    feedback_source: str = "human"      # "human" | "automated_test" | "regression"
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    metadata: dict[str, Any] = Field(default_factory=dict)


class HistoricalResult(BaseModel):
    """A stored intelligence execution result for historical analysis."""

    result_id: str
    operation_id: str
    operation_type: str
    context_summary: dict[str, Any] = Field(default_factory=dict)
    top_hypothesis_id: str = ""
    top_hypothesis_claim: str = ""
    confidence: float = 0.0
    confidence_band: str = ""
    evidence_count: int = 0
    has_contradictions: bool = False
    feedback: list[FeedbackRecord] = Field(default_factory=list)
    recorded_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class EvaluationSample(BaseModel):
    """A labelled sample for evaluating reasoning quality.

    context_input: The raw context dict used as input.
    expected_hypothesis_id: The ground-truth hypothesis ID.
    expected_confidence_band: The expected confidence band.
    """

    sample_id: str
    context_input: dict[str, Any] = Field(default_factory=dict)
    expected_hypothesis_id: str = ""
    expected_confidence_band: str = ""
    notes: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class ModelVersionMetadata(BaseModel):
    """Metadata for a reasoning configuration (version snapshot).

    In P1.0, a 'model version' is the set of configuration parameters
    that governed a reasoning pass.  No neural weights are involved.
    """

    version_id: str
    description: str = ""
    high_confidence_threshold: float = 0.75
    low_confidence_threshold: float = 0.35
    min_evidence_for_conclusion: int = 2
    contradiction_penalty: float = 0.4
    max_hypotheses: int = 50
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    notes: str = ""


class LearningEvent(BaseModel):
    """An audit log record for the learning subsystem."""

    event_id: str
    event_type: LearningEventType
    related_id: str = ""            # operation_id, feedback_id, etc.
    summary: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    data: dict[str, Any] = Field(default_factory=dict)
