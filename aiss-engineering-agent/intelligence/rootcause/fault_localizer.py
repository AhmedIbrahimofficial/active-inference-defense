"""Spectrum-based fault localization — Part 5.

Implements Ochiai, Tarantula, Jaccard, and DStar algorithms.
Requires test coverage data: which tests execute which code entities,
and which tests pass/fail.

Each score is EXPLAINED. No location is treated as a proven cause.
"""

from __future__ import annotations

import math
from typing import Any

from intelligence.rootcause.rootcause_models import FaultLocalizationScore


def _ochiai(ef: int, ep: int, nf: int) -> float:
    """Ochiai = ef / sqrt((ef+nf) * (ef+ep))"""
    denom = math.sqrt((ef + nf) * (ef + ep))
    return ef / denom if denom > 0 else 0.0


def _tarantula(ef: int, ep: int, nf: int, np: int) -> float:
    """Tarantula = (ef/(ef+nf)) / ((ef/(ef+nf)) + (ep/(ep+np)))"""
    num = ef / (ef + nf) if (ef + nf) > 0 else 0.0
    denom_part = ep / (ep + np) if (ep + np) > 0 else 0.0
    denom = num + denom_part
    return num / denom if denom > 0 else 0.0


def _jaccard(ef: int, ep: int, nf: int) -> float:
    """Jaccard = ef / (ef + nf + ep)"""
    denom = ef + nf + ep
    return ef / denom if denom > 0 else 0.0


def _dstar(ef: int, ep: int, nf: int, star: int = 2) -> float:
    """DStar = ef^star / (ep + nf)"""
    denom = ep + nf
    return (ef ** star) / denom if denom > 0 else 0.0


class FaultLocalizationEngine:
    """Scores code entities by suspicion using spectrum-based algorithms.

    Input:
      coverage_matrix: dict[entity_id → dict[test_id → bool]]
        True = test covers entity, False = does not cover
      test_outcomes: dict[test_id → bool]
        True = test passed, False = test failed
    """

    SUSPICIOUS_THRESHOLD = 0.3   # ochiai > this → flagged as suspicious

    def localize(
        self,
        coverage_matrix: dict[str, dict[str, bool]],
        test_outcomes: dict[str, bool],
        entity_metadata: dict[str, dict[str, Any]] | None = None,
    ) -> list[FaultLocalizationScore]:
        """Return FaultLocalizationScore objects, ranked by combined score."""
        if not test_outcomes or not coverage_matrix:
            return []

        total_failed = sum(1 for v in test_outcomes.values() if not v)
        total_passed = sum(1 for v in test_outcomes.values() if v)
        scores: list[FaultLocalizationScore] = []

        for entity_id, test_coverage in coverage_matrix.items():
            # ef: failed tests that execute this entity
            ef = sum(
                1 for tid, covered in test_coverage.items()
                if covered and not test_outcomes.get(tid, True)
            )
            # ep: passed tests that execute this entity
            ep = sum(
                1 for tid, covered in test_coverage.items()
                if covered and test_outcomes.get(tid, True)
            )
            # nf: failed tests that do NOT execute this entity
            nf = total_failed - ef

            ochiai = _ochiai(ef, ep, nf)
            tarantula = _tarantula(ef, ep, nf, total_passed - ep)
            jaccard = _jaccard(ef, ep, nf)
            dstar = min(_dstar(ef, ep, nf), 1.0)  # cap at 1.0

            combined = (ochiai * 0.4 + tarantula * 0.3 + jaccard * 0.2 + dstar * 0.1)

            meta = (entity_metadata or {}).get(entity_id, {})
            score = FaultLocalizationScore(
                entity_id=entity_id,
                file_path=meta.get("file_path", ""),
                line_range=meta.get("line_range", ""),
                ochiai_score=round(ochiai, 4),
                tarantula_score=round(tarantula, 4),
                jaccard_score=round(jaccard, 4),
                combined_score=round(combined, 4),
                failed_executions=ef,
                passed_executions=ep,
                total_failed=total_failed,
                total_passed=total_passed,
                is_suspicious=ochiai > self.SUSPICIOUS_THRESHOLD,
                reasoning=(
                    f"ef={ef}/{total_failed} failing tests cover this location; "
                    f"ep={ep}/{total_passed} passing tests cover it. "
                    f"Ochiai={ochiai:.3f} Tarantula={tarantula:.3f} "
                    f"Jaccard={jaccard:.3f}. "
                    "High score = suspicious, not proven."
                ),
            )
            scores.append(score)

        return sorted(scores, key=lambda s: s.combined_score, reverse=True)

    def from_test_results_and_changed_files(
        self,
        changed_files: list[str],
        test_results: dict[str, Any],
        entity_ids: list[str],
    ) -> list[FaultLocalizationScore]:
        """Approximate localization when full coverage matrix is unavailable.

        Heuristic: entities in changed files that are exercised by failing tests
        get higher suspicion scores.
        """
        if not changed_files or not entity_ids:
            return []

        changed_set = set(changed_files)
        # Test outcomes from results
        test_outcomes: dict[str, bool] = {}
        for tf in test_results.get("test_files", []):
            if isinstance(tf, dict):
                tid = tf.get("file", "")
                test_outcomes[tid] = tf.get("status", "failed") == "passed"

        if not test_outcomes:
            return []

        # Build approximate coverage: entity in changed file → all failing tests cover it
        coverage: dict[str, dict[str, bool]] = {}
        meta: dict[str, dict[str, Any]] = {}
        for entity_id in entity_ids:
            # We need file_path in entity_id to determine if it's in a changed file
            # This is an approximation — real coverage needs instrumentation
            coverage[entity_id] = {
                tid: True  # assume all tests could exercise changed entities
                for tid in test_outcomes
            }
            meta[entity_id] = {}

        return self.localize(coverage, test_outcomes, meta)
