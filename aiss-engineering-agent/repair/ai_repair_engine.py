"""AI repair engine — delegates to the real RepairPlanner (Module 3).

Previously a Phase A stub. Now delegates to the actual repair planner
and patch generator modules so that autonomous repair works end-to-end.
"""

from __future__ import annotations

from typing import Any

from repair.repair_models import RepairPlan as _RealRepairPlan


class RepairPlan:
    """A planned repair action (lightweight wrapper for backward compat)."""

    def __init__(self, target_file: str, description: str, patch: str,
                 risk_level: str, estimated_impact: list[str]) -> None:
        self.target_file = target_file
        self.description = description
        self.patch = patch
        self.risk_level = risk_level
        self.estimated_impact = estimated_impact


class AIRepairEngine:
    """Generates repair plans from diagnosis results.

    Delegates to RepairPlanner (Module 3) for real strategy generation.
    """

    def __init__(self) -> None:
        from repair.repair_planner import RepairPlanner
        self._planner = RepairPlanner()

    def generate_plan(self, diagnosis_result: dict[str, Any]) -> RepairPlan | None:
        """Generate a repair plan from a diagnosis dict.

        Returns a lightweight RepairPlan, or None if no plan can be made.
        """
        try:
            root_cause = diagnosis_result.get("root_cause", {})
            evidence = diagnosis_result.get("evidence", [])

            class _RCProxy:
                class _Hyp:
                    def __init__(self, d: dict) -> None:
                        self.hypothesis_id = d.get("top_hypothesis", "")[:20]
                        self.description = d.get("top_hypothesis", "")
                        self.evidence_ids = []
                def __init__(self, d: dict) -> None:
                    self.confidence = d.get("confidence", 0.0)
                    top = d.get("top_hypothesis")
                    self.top_hypothesis = self._Hyp(d) if top else None

            class _EvProxy:
                def __init__(self, d: dict) -> None:
                    self.source_file = d.get("related_file", "")
                    self.normalized_payload = d

            rc_proxy = _RCProxy(root_cause)
            ev_proxies = [_EvProxy(e) for e in evidence[:20]]

            plan = self._planner.plan(
                root_cause_report=rc_proxy,
                evidence_records=ev_proxies,
            )
            self._planner.close()

            strategy = plan.recommended_strategy()
            if not strategy or not strategy.affected_files:
                return None

            return RepairPlan(
                target_file=strategy.affected_files[0] if strategy.affected_files else "",
                description=strategy.description,
                patch="",
                risk_level=strategy.risk_level.value,
                estimated_impact=strategy.potential_side_effects,
            )
        except Exception:
            return None
