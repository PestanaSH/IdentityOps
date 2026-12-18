"""Transparent, documented scoring.

score = SEVERITY_WEIGHT[final_severity] x CONFIDENCE_FACTOR[confidence]

final_severity = rule base severity shifted by explicit, named adjustments (e.g. "+1: account is privileged").
The score is a *prioritisation aid inside one tenant*, not an industry-standard or certified risk metric.
"""

from dataclasses import dataclass
from typing import Any

from app.domain import SEVERITY_ORDER, Confidence, Severity

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 75,
    Severity.MEDIUM: 50,
    Severity.LOW: 25,
    Severity.INFORMATIONAL: 5,
}

CONFIDENCE_FACTOR: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.8,
    Confidence.LOW: 0.6,
}


@dataclass(frozen=True, slots=True)
class Adjustment:
    levels: int
    reason: str


def shift(severity: Severity, levels: int) -> Severity:
    idx = SEVERITY_ORDER.index(severity) + levels
    return SEVERITY_ORDER[max(0, min(len(SEVERITY_ORDER) - 1, idx))]


def compute(
    base: Severity, adjustments: list[Adjustment], confidence: Confidence
) -> tuple[Severity, float, dict[str, Any]]:
    final = shift(base, sum(a.levels for a in adjustments))
    weight = SEVERITY_WEIGHT[final]
    factor = CONFIDENCE_FACTOR[confidence]
    score = round(weight * factor, 1)
    breakdown = {
        "base_severity": base.value,
        "adjustments": [{"levels": a.levels, "reason": a.reason} for a in adjustments],
        "final_severity": final.value,
        "severity_weight": weight,
        "confidence": confidence.value,
        "confidence_factor": factor,
        "score": score,
        "formula": "score = severity_weight x confidence_factor",
    }
    return final, score, breakdown
