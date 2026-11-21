"""Module 2 — Log & Runtime Intelligence Engine.

Provides deep runtime observation, structured log normalization,
error correlation, runtime-to-code mapping, and anomaly detection.

This module feeds the Evidence Intelligence Engine (Part 3) and
Root Cause Reasoning Engine (Part 5) with live runtime observations.
"""

from intelligence.runtime.runtime_engine import RuntimeIntelligenceEngine
from intelligence.runtime.runtime_models import (
    AnomalyReport,
    AnomalyType,
    CorrelationGroup,
    MetricBaseline,
    NormalizedEvent,
    ObservationFreshness,
    ProcessInfo,
    RuntimeEventCategory,
    RuntimeEventSeverity,
    RuntimeObservation,
    RuntimeSnapshot,
    ServiceInfo,
)

__all__ = [
    "RuntimeIntelligenceEngine",
    "NormalizedEvent",
    "RuntimeObservation",
    "RuntimeSnapshot",
    "RuntimeEventCategory",
    "RuntimeEventSeverity",
    "ObservationFreshness",
    "ProcessInfo",
    "ServiceInfo",
    "CorrelationGroup",
    "AnomalyReport",
    "AnomalyType",
    "MetricBaseline",
]
