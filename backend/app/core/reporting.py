"""Turns signals, DLP findings and a risk assessment into the API result parts.

Shared by input scanning, output inspection and the tool gateway, so every
result explains itself the same way.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable, Sequence

from app.core.models import AppliedPolicy, DLPFindingOut, Reason, Threat
from app.core.policy import Policy, PolicyFacts, PolicyOutcome
from app.core.risk import RiskAssessment, severity_for
from app.core.types import SEVERITY_ORDER, Severity, Signal, Source, ThreatCategory
from app.detectors.dlp import DLPFinding

DLP_WEIGHT = {Severity.LOW: 0.15, Severity.MEDIUM: 0.3, Severity.HIGH: 0.5, Severity.CRITICAL: 0.9}


def new_request_id(prefix: str = "req") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:24]}"


def dlp_signals(segment_id: str, source: Source, findings: Iterable[DLPFinding]) -> list[Signal]:
    """One signal per entity label; the weight follows the worst severity seen."""
    grouped: dict[str, list[DLPFinding]] = {}
    for f in findings:
        grouped.setdefault(f.label, []).append(f)
    signals = []
    for label, items in grouped.items():
        worst = max(items, key=lambda f: SEVERITY_ORDER[f.severity])
        signals.append(
            Signal(
                rule_id=f"DLP-{label}",
                category=ThreatCategory.SENSITIVE_DATA,
                weight=DLP_WEIGHT[worst.severity],
                description=f"Sensitive data detected: {label.lower().replace('_', ' ')} (action: {worst.action})",
                segment_id=segment_id,
                source=source,
                view="clean",
                evidence=f"{len(items)}x {label} ({worst.length} chars, fp:{worst.fingerprint})",
                obfuscated=worst.encoded,
            )
        )
    return signals


def policy_facts(assessment: RiskAssessment, findings: Sequence[DLPFinding]) -> PolicyFacts:
    counted = [ws.signal for ws in assessment.weighted]
    return PolicyFacts(
        risk=assessment.risk,
        category_scores=assessment.category_scores,
        dlp_actions=frozenset(f.action for f in findings),
        dlp_entities=frozenset(f.entity for f in findings),
        obfuscation=any(s.obfuscated or s.category is ThreatCategory.OBFUSCATION for s in counted),
        sources=frozenset(s.source.value for s in counted),
        rule_ids=frozenset(s.rule_id for s in counted),
    )


def threats(assessment: RiskAssessment, findings: Sequence[DLPFinding]) -> list[Threat]:
    counts = Counter(ws.signal.category for ws in assessment.weighted)
    return [
        Threat(
            category=cat,
            score=round(score * 100, 1),
            severity=_category_severity(cat, score, findings),
            signals=counts[cat],
        )
        for cat, score in sorted(assessment.category_scores.items(), key=lambda kv: kv[1], reverse=True)
    ]


def reasons(assessment: RiskAssessment) -> list[Reason]:
    return [
        Reason(
            rule_id=ws.signal.rule_id,
            category=ws.signal.category,
            description=ws.signal.description,
            segment=ws.signal.segment_id,
            source=ws.signal.source,
            view=ws.signal.view,
            evidence=ws.signal.evidence,
            base_weight=round(ws.signal.weight, 4),
            weight=round(ws.weight, 4),
            obfuscated=ws.signal.obfuscated,
            meta_discussion=ws.signal.meta_discussion,
        )
        for ws in assessment.weighted
    ]


def dlp_out(findings: Iterable[DLPFinding]) -> list[DLPFindingOut]:
    return [
        DLPFindingOut(
            entity=f.entity,
            label=f.label,
            segment=f.segment_id,
            action=f.action,
            severity=f.severity,
            length=f.length,
            fingerprint=f.fingerprint,
            encoded=f.encoded,
        )
        for f in findings
    ]


def applied_policy(policy: Policy, outcome: PolicyOutcome) -> AppliedPolicy:
    return AppliedPolicy(
        name=policy.name,
        version=policy.version,
        rule_id=outcome.rule_id,
        rule_description=outcome.rule_description,
    )


def _category_severity(cat: ThreatCategory, score: float, findings: Sequence[DLPFinding]) -> Severity:
    if cat is ThreatCategory.SENSITIVE_DATA and findings:
        return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s])
    return severity_for(score)
