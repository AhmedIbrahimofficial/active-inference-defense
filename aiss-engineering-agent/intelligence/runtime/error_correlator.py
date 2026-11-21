"""Module 2 — Error Correlation Engine (Capability C).

Identifies relationships between NormalizedEvents.

Correlation strategies (applied in priority order):
  1. Explicit: shared trace_id or non-empty causal_group_id.
  2. Signature: same error_signature within a short time window.
  3. Temporal + semantic: events close in time with related categories
     and consistent component or source, with an explicit explanation
     of why they are grouped.

Important: temporal proximity alone does NOT establish a correlation.
Two simultaneous unrelated errors are NOT grouped.  We require at least
one additional signal (shared signature, source, or category chain).

Each CorrelationGroup records its ``correlation_basis`` so downstream
consumers know *why* events were grouped.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from intelligence.runtime.runtime_models import (
    CorrelationGroup,
    NormalizedEvent,
    RuntimeEventCategory,
)

logger = logging.getLogger(__name__)

# Maximum time window for temporal correlation
_TEMPORAL_WINDOW_S = 10.0

# Categories that form plausible causal chains
# key → set of categories that key can CAUSE
_CAUSAL_CHAIN: dict[str, set[str]] = {
    RuntimeEventCategory.DB_CONNECTION_FAILURE.value: {
        RuntimeEventCategory.API_RESPONSE_FAILURE.value,
        RuntimeEventCategory.BACKGROUND_JOB_FAILURE.value,
        RuntimeEventCategory.EXCEPTION.value,
    },
    RuntimeEventCategory.SERVICE_DOWN.value: {
        RuntimeEventCategory.API_RESPONSE_FAILURE.value,
        RuntimeEventCategory.BACKGROUND_JOB_FAILURE.value,
        RuntimeEventCategory.HEALTH_CHECK_FAILURE.value,
    },
    RuntimeEventCategory.PROCESS_CRASH.value: {
        RuntimeEventCategory.SERVICE_DOWN.value,
        RuntimeEventCategory.BACKGROUND_JOB_FAILURE.value,
        RuntimeEventCategory.UNHANDLED_ERROR.value,
    },
    RuntimeEventCategory.EXCEPTION.value: {
        RuntimeEventCategory.API_RESPONSE_FAILURE.value,
        RuntimeEventCategory.TEST_FAILURE.value,
    },
}


class ErrorCorrelator:
    """Identifies causal groups among NormalizedEvents.

    Usage:
        correlator = ErrorCorrelator()
        groups = correlator.correlate(events)
    """

    def correlate(self, events: list[NormalizedEvent]) -> list[CorrelationGroup]:
        """Group events into correlation groups.

        Events not matching any correlation criterion are left ungrouped
        (they appear in no CorrelationGroup — do not force-group everything).

        Returns list of CorrelationGroup objects, each with ≥2 events.
        """
        if not events:
            return []

        # Map event_id → event for quick lookup
        ev_map = {e.event_id: e for e in events}

        # group_id → set of event_ids
        groups: dict[str, set[str]] = {}
        # event_id → group_id (for union-find-style merging)
        ev_to_group: dict[str, str] = {}

        def _add_to_group(gid: str, eid: str) -> None:
            groups.setdefault(gid, set()).add(eid)
            ev_to_group[eid] = gid

        def _merge_groups(gid_a: str, gid_b: str) -> str:
            """Merge group B into group A.  Returns surviving group ID."""
            if gid_a == gid_b:
                return gid_a
            members_b = groups.pop(gid_b, set())
            groups.setdefault(gid_a, set()).update(members_b)
            for eid in members_b:
                ev_to_group[eid] = gid_a
            return gid_a

        # Correlation basis tracking: group_id → list of basis descriptions
        basis_map: defaultdict[str, list[str]] = defaultdict(list)

        # ── Strategy 1: Explicit trace_id ──────────────────────────
        trace_buckets: defaultdict[str, list[str]] = defaultdict(list)
        for ev in events:
            if ev.trace_id:
                trace_buckets[ev.trace_id].append(ev.event_id)

        for trace_id, eids in trace_buckets.items():
            if len(eids) < 2:
                continue
            gid = str(uuid.uuid4())
            for eid in eids:
                if eid in ev_to_group:
                    gid = _merge_groups(ev_to_group[eid], gid)
                _add_to_group(gid, eid)
            basis_map[gid].append(f"shared trace_id={trace_id}")

        # ── Strategy 2: Explicit causal_group_id ───────────────────
        causal_buckets: defaultdict[str, list[str]] = defaultdict(list)
        for ev in events:
            if ev.causal_group_id:
                causal_buckets[ev.causal_group_id].append(ev.event_id)

        for cg_id, eids in causal_buckets.items():
            if len(eids) < 2:
                continue
            gid = str(uuid.uuid4())
            for eid in eids:
                if eid in ev_to_group:
                    existing = ev_to_group[eid]
                    gid = _merge_groups(existing, gid)
                _add_to_group(gid, eid)
            basis_map[gid].append(f"shared causal_group_id={cg_id}")

        # ── Strategy 3: Same error signature within time window ────
        sig_buckets: defaultdict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.error_signature:
                sig_buckets[ev.error_signature].append(ev)

        for sig, sig_events in sig_buckets.items():
            if len(sig_events) < 2:
                continue
            sig_events_sorted = sorted(sig_events, key=lambda e: e.timestamp)
            # Sliding window
            for idx, ev_a in enumerate(sig_events_sorted):
                for ev_b in sig_events_sorted[idx + 1:]:
                    gap = abs((ev_b.timestamp - ev_a.timestamp).total_seconds())
                    if gap > _TEMPORAL_WINDOW_S * 6:  # wider window for signature match
                        break
                    gid_a = ev_to_group.get(ev_a.event_id)
                    gid_b = ev_to_group.get(ev_b.event_id)
                    if gid_a and gid_b:
                        new_gid = _merge_groups(gid_a, gid_b)
                        basis_map[new_gid].append(f"repeated error_signature={sig[:8]}")
                    elif gid_a:
                        _add_to_group(gid_a, ev_b.event_id)
                        basis_map[gid_a].append(f"repeated error_signature={sig[:8]}")
                    elif gid_b:
                        _add_to_group(gid_b, ev_a.event_id)
                        basis_map[gid_b].append(f"repeated error_signature={sig[:8]}")
                    else:
                        new_gid = str(uuid.uuid4())
                        _add_to_group(new_gid, ev_a.event_id)
                        _add_to_group(new_gid, ev_b.event_id)
                        basis_map[new_gid].append(f"repeated error_signature={sig[:8]}")

        # ── Strategy 4: Temporal + causal chain ───────────────────
        time_sorted = sorted(events, key=lambda e: e.timestamp)
        for idx, ev_a in enumerate(time_sorted):
            causes = _CAUSAL_CHAIN.get(ev_a.category.value, set())
            if not causes:
                continue
            for ev_b in time_sorted[idx + 1:]:
                gap = (ev_b.timestamp - ev_a.timestamp).total_seconds()
                if gap > _TEMPORAL_WINDOW_S:
                    break
                if ev_b.category.value not in causes:
                    continue
                # Also require: same source OR same component
                same_source = bool(
                    (ev_a.source and ev_a.source == ev_b.source)
                    or (ev_a.component_id and ev_a.component_id == ev_b.component_id)
                )
                if not same_source:
                    continue

                basis_desc = (
                    f"causal_chain: {ev_a.category.value} → {ev_b.category.value} "
                    f"within {gap:.1f}s, shared_source={ev_a.source or ev_a.component_id}"
                )
                gid_a = ev_to_group.get(ev_a.event_id)
                gid_b = ev_to_group.get(ev_b.event_id)
                if gid_a and gid_b:
                    new_gid = _merge_groups(gid_a, gid_b)
                    basis_map[new_gid].append(basis_desc)
                elif gid_a:
                    _add_to_group(gid_a, ev_b.event_id)
                    basis_map[gid_a].append(basis_desc)
                elif gid_b:
                    _add_to_group(gid_b, ev_a.event_id)
                    basis_map[gid_b].append(basis_desc)
                else:
                    new_gid = str(uuid.uuid4())
                    _add_to_group(new_gid, ev_a.event_id)
                    _add_to_group(new_gid, ev_b.event_id)
                    basis_map[new_gid].append(basis_desc)

        # ── Build CorrelationGroup objects ─────────────────────────
        result: list[CorrelationGroup] = []
        for gid, member_ids in groups.items():
            if len(member_ids) < 2:
                continue
            member_events = [ev_map[eid] for eid in member_ids if eid in ev_map]
            if not member_events:
                continue

            # Choose primary event: highest severity, then most recent
            sev_order = {
                "critical": 0, "error": 1, "warning": 2, "info": 3, "debug": 4
            }
            primary = min(
                member_events,
                key=lambda e: (sev_order.get(e.severity.value, 9), -e.timestamp.timestamp()),
            )

            # Confidence: more evidence strategies → higher confidence
            n_basis = len(set(basis_map.get(gid, [])))
            confidence = min(0.95, 0.5 + n_basis * 0.15)

            basis_text = "; ".join(sorted(set(basis_map.get(gid, ["unknown"])))) or "unknown"

            result.append(CorrelationGroup(
                group_id=gid,
                events=list(member_ids),
                correlation_basis=basis_text,
                primary_event_id=primary.event_id,
                confidence=confidence,
            ))

        # Sort by size descending (most informative groups first)
        result.sort(key=lambda g: len(g.events), reverse=True)
        return result

    def assign_causal_group_ids(self, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        """In-place assign causal_group_id to events that belong to a correlation group.

        Events not in any group retain their existing causal_group_id (which may be "").
        Returns the same list (mutated).
        """
        groups = self.correlate(events)
        ev_map = {e.event_id: e for e in events}
        for group in groups:
            for eid in group.events:
                ev = ev_map.get(eid)
                if ev and not ev.causal_group_id:
                    ev.causal_group_id = group.group_id
        return events
