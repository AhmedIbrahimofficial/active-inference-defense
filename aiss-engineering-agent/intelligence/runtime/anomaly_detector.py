"""Module 2 — Anomaly Detection (Capability E).

Detects unusual runtime behavior using statistical methods.

Techniques:
  - Z-score against Welford online mean/variance (error rate, latency, resource usage)
  - Repeated failure detection (same error_signature appearing N+ times)
  - New error type detection (signature never seen before in baselines)
  - Error rate spike detection (count in recent window vs baseline rate)

Design constraints:
  - Adaptive baselines update from actual observations, never from invented data.
  - Normal fluctuations are NOT labeled as anomalies.
  - Every AnomalyReport carries confidence and an explanation.
  - We do NOT claim an anomaly is confirmed unless we have multiple independent
    signals supporting it.
  - Minimum N observations required before any anomaly can fire (avoids
    false positives on first startup).
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from intelligence.runtime.runtime_models import (
    AnomalyReport,
    AnomalyType,
    MetricBaseline,
    NormalizedEvent,
    RuntimeEventSeverity,
)

logger = logging.getLogger(__name__)

# Minimum observations before anomaly detection activates
_MIN_BASELINE_N = 5

# Z-score threshold for anomaly (3-sigma)
_ZSCORE_THRESHOLD = 3.0

# Repeated failure threshold
_REPEATED_FAILURE_THRESHOLD = 3

# Error rate spike threshold (observed / baseline rate)
_RATE_SPIKE_FACTOR = 3.0

# Window for rate calculations (seconds)
_RATE_WINDOW_S = 60


class AnomalyDetector:
    """Detects anomalies in runtime observations.

    Maintains in-memory baselines (backed by RuntimeStore for persistence).
    Baselines are loaded from the store on first access and saved after
    each detection cycle.
    """

    def __init__(self, store: Any | None = None) -> None:
        """
        Args:
            store: RuntimeStore instance for baseline persistence.
                   When None, baselines are in-memory only (lost on restart).
        """
        self._store = store
        # In-memory baseline cache: metric_key → MetricBaseline
        self._baselines: dict[str, MetricBaseline] = {}
        # Seen error signatures: signature → count (across all time, in-memory)
        self._signature_counts: Counter[str] = Counter()

    # ── Main detection entry point ────────────────────────────────────

    def detect(
        self,
        events: list[NormalizedEvent],
        window_start: datetime | None = None,
        window_end: datetime | None = None,
    ) -> list[AnomalyReport]:
        """Detect anomalies in a batch of events.

        Args:
            events: Batch of NormalizedEvents from the current observation cycle.
            window_start: Start of the time window (defaults to 60s ago).
            window_end: End of the time window (defaults to now).

        Returns:
            List of AnomalyReport objects for detected anomalies.
        """
        if not events:
            return []

        now = datetime.now(UTC)
        window_end = window_end or now
        window_start = window_start or (now - timedelta(seconds=_RATE_WINDOW_S))

        anomalies: list[AnomalyReport] = []

        # 1. Update signature counts
        for ev in events:
            if ev.error_signature:
                self._signature_counts[ev.error_signature] += 1

        # 2. Repeated failure detection
        anomalies.extend(self._detect_repeated_failures(events))

        # 3. Error rate spike
        anomalies.extend(self._detect_error_rate_spike(events, window_start, window_end))

        # 4. New error type detection
        anomalies.extend(self._detect_new_error_types(events))

        # 5. Resource anomalies (if events carry resource metrics in extra)
        anomalies.extend(self._detect_resource_anomalies(events))

        # Update baselines
        self._update_error_rate_baseline(events, window_start, window_end)

        return anomalies

    # ── Detection methods ─────────────────────────────────────────────

    def _detect_repeated_failures(self, events: list[NormalizedEvent]) -> list[AnomalyReport]:
        """Detect signatures appearing ≥ _REPEATED_FAILURE_THRESHOLD times."""
        anomalies: list[AnomalyReport] = []
        # Count signatures in this batch
        batch_counts: Counter[str] = Counter()
        sig_to_events: dict[str, list[NormalizedEvent]] = {}
        for ev in events:
            if ev.error_signature and ev.severity.value in ("error", "critical"):
                batch_counts[ev.error_signature] += 1
                sig_to_events.setdefault(ev.error_signature, []).append(ev)

        for sig, count in batch_counts.items():
            total = self._signature_counts.get(sig, 0)
            if count < _REPEATED_FAILURE_THRESHOLD and total < _REPEATED_FAILURE_THRESHOLD:
                continue
            evs = sig_to_events[sig]
            primary = evs[0]
            description = (
                f"Error '{primary.error_type or primary.message[:60]}' "
                f"repeated {count}× in this cycle (total {total}× seen)"
            )
            confidence = min(0.9, 0.5 + (count - _REPEATED_FAILURE_THRESHOLD) * 0.1)
            anomalies.append(AnomalyReport(
                anomaly_id=_anomaly_id(f"repeated:{sig}"),
                anomaly_type=AnomalyType.REPEATED_FAILURE,
                description=description,
                affected_component=primary.component_id or primary.source,
                metric_name="failure_count",
                observed_value=float(count),
                baseline_value=float(_REPEATED_FAILURE_THRESHOLD - 1),
                deviation_factor=count / max(1, _REPEATED_FAILURE_THRESHOLD - 1),
                related_event_ids=[e.event_id for e in evs[:10]],
                confidence=confidence,
                notes=f"error_signature={sig[:16]}",
            ))
        return anomalies

    def _detect_error_rate_spike(
        self,
        events: list[NormalizedEvent],
        window_start: datetime,
        window_end: datetime,
    ) -> list[AnomalyReport]:
        """Detect when error rate in this window is >> baseline rate."""
        anomalies: list[AnomalyReport] = []

        # Count errors in the window
        window_errors = sum(
            1 for e in events
            if e.severity.value in ("error", "critical")
            and window_start <= e.timestamp <= window_end
        )
        window_duration_s = max(1.0, (window_end - window_start).total_seconds())
        observed_rate = window_errors / window_duration_s  # errors/sec

        baseline = self._get_or_create_baseline("error_rate", "")
        if baseline.n < _MIN_BASELINE_N:
            # Not enough history — update but don't report
            return []

        z = baseline.z_score(observed_rate)
        if z is None or z < _ZSCORE_THRESHOLD:
            return []

        deviation_factor = observed_rate / max(1e-9, baseline.mean)
        if deviation_factor < _RATE_SPIKE_FACTOR:
            return []

        description = (
            f"Error rate spike: {observed_rate:.3f} errors/s "
            f"vs baseline mean {baseline.mean:.3f} errors/s "
            f"(z={z:.1f}, ×{deviation_factor:.1f} baseline)"
        )
        confidence = min(0.90, 0.6 + (z - _ZSCORE_THRESHOLD) * 0.05)
        related = [e.event_id for e in events if e.severity.value in ("error", "critical")][:10]
        anomalies.append(AnomalyReport(
            anomaly_id=_anomaly_id(f"error_rate:{window_start.isoformat()}"),
            anomaly_type=AnomalyType.ERROR_RATE_SPIKE,
            description=description,
            metric_name="error_rate",
            baseline_value=baseline.mean,
            observed_value=observed_rate,
            deviation_factor=deviation_factor,
            related_event_ids=related,
            confidence=confidence,
            notes=f"z_score={z:.2f}, window={window_duration_s:.0f}s",
        ))
        return anomalies

    def _detect_new_error_types(self, events: list[NormalizedEvent]) -> list[AnomalyReport]:
        """Detect error signatures that have never appeared in baselines before."""
        anomalies: list[AnomalyReport] = []
        for ev in events:
            if not ev.error_signature or ev.severity.value not in ("error", "critical"):
                continue
            # Count total occurrences — if this is literally the first time, flag it
            total = self._signature_counts.get(ev.error_signature, 0)
            if total == 1:  # just incremented above, so this is the FIRST occurrence
                description = (
                    f"New error type observed for the first time: "
                    f"'{ev.error_type or ev.message[:60]}'"
                )
                anomalies.append(AnomalyReport(
                    anomaly_id=_anomaly_id(f"new_error:{ev.error_signature}"),
                    anomaly_type=AnomalyType.NEW_ERROR_TYPE,
                    description=description,
                    affected_component=ev.component_id or ev.source,
                    metric_name="new_error_signature",
                    related_event_ids=[ev.event_id],
                    confidence=0.65,  # first occurrence is notable but not alarming
                    notes=f"error_signature={ev.error_signature[:16]}",
                ))
        return anomalies

    def _detect_resource_anomalies(self, events: list[NormalizedEvent]) -> list[AnomalyReport]:
        """Detect resource pressure from events that carry extra.memory_mb or extra.cpu_percent."""
        anomalies: list[AnomalyReport] = []
        for ev in events:
            if ev.category.value != "resource_pressure":
                continue
            for metric in ("memory_mb", "cpu_percent"):
                val = ev.extra.get(metric)
                if val is None:
                    continue
                try:
                    fval = float(val)
                except (TypeError, ValueError):
                    continue

                baseline = self._get_or_create_baseline(metric, ev.component_id)
                if baseline.n < _MIN_BASELINE_N:
                    continue
                z = baseline.z_score(fval)
                if z is None or z < _ZSCORE_THRESHOLD:
                    continue

                description = (
                    f"Resource anomaly: {metric}={fval:.1f} "
                    f"vs baseline mean={baseline.mean:.1f} (z={z:.1f})"
                )
                anomalies.append(AnomalyReport(
                    anomaly_id=_anomaly_id(f"resource:{metric}:{ev.event_id}"),
                    anomaly_type=AnomalyType.RESOURCE_ANOMALY,
                    description=description,
                    affected_component=ev.component_id or ev.source,
                    metric_name=metric,
                    baseline_value=baseline.mean,
                    observed_value=fval,
                    deviation_factor=fval / max(1e-9, baseline.mean),
                    related_event_ids=[ev.event_id],
                    confidence=min(0.85, 0.5 + (z - _ZSCORE_THRESHOLD) * 0.07),
                    notes=f"z_score={z:.2f}",
                ))
        return anomalies

    # ── Baseline management ───────────────────────────────────────────

    def _get_or_create_baseline(self, metric_name: str, component_id: str) -> MetricBaseline:
        key = f"{component_id}:{metric_name}"
        if key not in self._baselines:
            if self._store:
                try:
                    self._baselines[key] = self._store.load_baseline(metric_name, component_id)
                except Exception:
                    self._baselines[key] = MetricBaseline(
                        metric_name=metric_name, component_id=component_id
                    )
            else:
                self._baselines[key] = MetricBaseline(
                    metric_name=metric_name, component_id=component_id
                )
        return self._baselines[key]

    def _update_error_rate_baseline(
        self,
        events: list[NormalizedEvent],
        window_start: datetime,
        window_end: datetime,
    ) -> None:
        """Update the error rate baseline with this window's rate."""
        window_errors = sum(
            1 for e in events
            if e.severity.value in ("error", "critical")
            and window_start <= e.timestamp <= window_end
        )
        duration_s = max(1.0, (window_end - window_start).total_seconds())
        rate = window_errors / duration_s

        baseline = self._get_or_create_baseline("error_rate", "")
        baseline.update(rate)

        if self._store:
            try:
                self._store.save_baseline(baseline)
            except Exception as exc:
                logger.debug("Failed to persist error_rate baseline: %s", exc)

    def update_resource_baselines(self, metric_name: str, value: float, component_id: str = "") -> None:
        """Update a resource metric baseline with a new observation."""
        baseline = self._get_or_create_baseline(metric_name, component_id)
        baseline.update(value)
        if self._store:
            try:
                self._store.save_baseline(baseline)
            except Exception as exc:
                logger.debug("Failed to persist %s baseline: %s", metric_name, exc)


def _anomaly_id(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:20]
