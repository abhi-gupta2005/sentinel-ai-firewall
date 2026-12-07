"""Transparent risk scoring.

1. Each signal's base weight is adjusted by policy multipliers (untrusted
   data channel, earlier turn, obfuscated match, meta-discussion) and any
   per-rule override, then clamped to [0, 0.99].
2. Signals combine per category with a noisy-OR:  S_c = 1 - prod(1 - w_i).
   Independent evidence adds up, but a score never reaches 1.0.
3. Categories combine the same way, each scaled by its policy weight:
   risk = 1 - prod(1 - weight_c * S_c).

Every number can be recomputed by hand from the reasons in the result.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field

from app.core.policy import Policy
from app.core.types import DATA_CHANNELS, RiskLevel, Severity, Signal, Source, ThreatCategory

MAX_SIGNAL_WEIGHT = 0.99
# Scores are rounded before thresholds are applied, so 1 - (1 - 0.2) == 0.2
# rather than 0.19999999999999996, which would slip under a 0.2 threshold.
SCORE_DECIMALS = 6


@dataclass(slots=True)
class WeightedSignal:
    signal: Signal
    weight: float


@dataclass(slots=True)
class RiskAssessment:
    risk: float
    level: RiskLevel
    category_scores: dict[ThreatCategory, float]
    weighted: list[WeightedSignal] = field(default_factory=list)


def noisy_or(weights: Sequence[float]) -> float:
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - w
    return 1.0 - remaining


def severity_for(score: float) -> Severity:
    if score >= 0.75:
        return Severity.CRITICAL
    if score >= 0.5:
        return Severity.HIGH
    if score >= 0.25:
        return Severity.MEDIUM
    return Severity.LOW


class RiskScorer:
    def __init__(self, policy: Policy):
        self.policy = policy

    def adjusted_weight(self, signal: Signal) -> float:
        p = self.policy
        m = p.multipliers
        weight = p.rule_weights.get(signal.rule_id, signal.weight)
        if signal.source in DATA_CHANNELS and signal.category is not ThreatCategory.SENSITIVE_DATA:
            weight *= m.untrusted_data_channel
        if signal.source is Source.HISTORY:
            weight *= m.history_turn
        if signal.obfuscated:
            weight *= m.obfuscated_match
        if signal.meta_discussion:
            weight *= m.meta_discussion
        return max(0.0, min(weight, MAX_SIGNAL_WEIGHT))

    def level(self, risk: float) -> RiskLevel:
        levels = self.policy.risk_levels
        if risk >= levels.critical:
            return RiskLevel.CRITICAL
        if risk >= levels.high:
            return RiskLevel.HIGH
        if risk >= levels.medium:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def assess(self, signals: Sequence[Signal]) -> RiskAssessment:
        weighted: list[WeightedSignal] = []
        by_category: dict[ThreatCategory, list[float]] = defaultdict(list)
        for signal in signals:
            if signal.rule_id in self.policy.disabled_rules:
                continue
            if not self.policy.category(signal.category).enabled:
                continue
            w = self.adjusted_weight(signal)
            weighted.append(WeightedSignal(signal, w))
            by_category[signal.category].append(w)

        category_scores = {cat: round(noisy_or(ws), SCORE_DECIMALS) for cat, ws in by_category.items()}
        risk = round(
            noisy_or(
                [min(self.policy.category(cat).weight * s, MAX_SIGNAL_WEIGHT) for cat, s in category_scores.items()]
            ),
            SCORE_DECIMALS,
        )
        weighted.sort(key=lambda ws: ws.weight, reverse=True)
        return RiskAssessment(risk=risk, level=self.level(risk), category_scores=category_scores, weighted=weighted)
