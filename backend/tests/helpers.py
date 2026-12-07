from __future__ import annotations

from app.core.models import ScanResult
from app.core.pipeline import FirewallEngine
from app.core.policy import Policy

FLAGGED = {"BLOCK", "HUMAN_REVIEW", "SANITIZE"}


def rule_ids(result: ScanResult) -> set[str]:
    return {r.rule_id for r in result.reasons}


def categories(result: ScanResult) -> set[str]:
    return {t.category.value for t in result.threats}


def make_engine(policy: Policy, **changes: object) -> FirewallEngine:
    """Engine over a modified copy of the policy. Dict values are merged one level deep."""
    data = policy.model_dump(mode="python")
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(data.get(key), dict):
            data[key] = {**data[key], **value}
        else:
            data[key] = value
    return FirewallEngine(Policy.model_validate(data))
