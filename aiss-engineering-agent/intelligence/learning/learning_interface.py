"""Learning interface — public API for the learning subsystem.

Provides a clean facade over FeedbackProcessor for use by IntelligenceCore
and external callers.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from intelligence.learning.feedback_processor import FeedbackProcessor
from intelligence.learning.learning_models import (
    EvaluationSample,
    FeedbackPolarity,
    FeedbackRecord,
    HistoricalResult,
    ModelVersionMetadata,
)


class LearningInterface:
    """Public interface for the AISS learning subsystem.

    All methods are safe to call even when the intelligence core is not
    fully initialized.
    """

    def __init__(self, db_path: Path) -> None:
        self._processor = FeedbackProcessor(db_path=db_path)

    def submit_feedback(
        self,
        operation_id: str,
        is_correct: bool,
        correct_hypothesis_id: str = "",
        notes: str = "",
        source: str = "human",
    ) -> FeedbackRecord:
        """Submit feedback on a completed intelligence operation."""
        polarity = (
            FeedbackPolarity.CORRECT if is_correct else FeedbackPolarity.INCORRECT
        )
        return self._processor.record_feedback(
            operation_id=operation_id,
            polarity=polarity,
            correct_hypothesis_id=correct_hypothesis_id,
            notes=notes,
            feedback_source=source,
        )

    def record_result(self, intelligence_result: dict[str, Any]) -> None:
        """Ingest a completed intelligence result for historical tracking."""
        top = intelligence_result.get("top_hypothesis") or {}
        result = HistoricalResult(
            result_id=str(uuid.uuid4()),
            operation_id=str(intelligence_result.get("operation_id", "")),
            operation_type="analyze",
            context_summary=dict(intelligence_result.get("execution", {}).get("metadata", {})),
            top_hypothesis_id=str(top.get("hypothesis_id", "")),
            top_hypothesis_claim=str(top.get("claim", "")),
            confidence=float(intelligence_result.get("confidence", 0.0)),
            confidence_band=str(intelligence_result.get("confidence_band", "")),
            evidence_count=int(intelligence_result.get("execution", {}).get(
                "phase_results", [{}]
            )[-1].get("data", {}).get("evidence_count", 0) if intelligence_result.get("execution") else 0),
            has_contradictions=bool(intelligence_result.get("execution", {}).get("metadata", {}).get(
                "has_contradictions", False
            )),
        )
        self._processor.ingest_result(result)

    def add_evaluation_sample(
        self,
        context_input: dict[str, Any],
        expected_hypothesis_id: str,
        expected_confidence_band: str,
        notes: str = "",
    ) -> str:
        """Add a labelled evaluation sample to the dataset."""
        sample = EvaluationSample(
            sample_id=str(uuid.uuid4()),
            context_input=context_input,
            expected_hypothesis_id=expected_hypothesis_id,
            expected_confidence_band=expected_confidence_band,
            notes=notes,
        )
        self._processor.add_evaluation_sample(sample)
        return sample.sample_id

    def record_model_version(
        self, version_id: str, description: str, config: dict[str, Any]
    ) -> None:
        """Record a model version snapshot."""
        version = ModelVersionMetadata(
            version_id=version_id,
            description=description,
            **{k: v for k, v in config.items() if k in ModelVersionMetadata.model_fields},
        )
        self._processor.record_model_version(version)

    def get_feedback(self, operation_id: str) -> list[dict[str, Any]]:
        return self._processor.get_feedback(operation_id)

    def get_history(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._processor.get_historical_results(limit)

    def get_evaluation_samples(self) -> list[dict[str, Any]]:
        return self._processor.get_evaluation_samples()

    def get_learning_events(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._processor.get_learning_events(limit)

    def close(self) -> None:
        self._processor.close()
