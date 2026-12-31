"""Risk scoring over the verdict matrix."""
from __future__ import annotations

from typing import Iterable

from core.interfaces import RiskScorer

WEIGHTS = {"Blind Spot": 10, "Detected": 6, "Blocked": 0, "Not reached": 0}


class WeightedRiskScorer(RiskScorer):
    """0 = every stage stopped, 100 = every stage exploited and unseen."""

    def __init__(self, weights: dict | None = None) -> None:
        self.weights = weights or WEIGHTS

    def score(self, rows: Iterable[dict]) -> dict:
        rows = list(rows)
        total = sum(self.weights.get(r["verdict"], 0) for r in rows)
        maximum = 10 * max(len(rows), 1)
        score = round(100 * total / maximum, 1)
        grade = "A" if score == 0 else "B" if score < 34 else "C" if score < 67 else "D"
        return {
            "score": score,
            "grade": grade,
            "blind_spots": sum(1 for r in rows if r["verdict"] == "Blind Spot"),
            "detected_only": sum(1 for r in rows if r["verdict"] == "Detected"),
            "blocked": sum(1 for r in rows if r["verdict"] == "Blocked"),
            "not_reached": sum(1 for r in rows if r["verdict"] == "Not reached"),
        }
