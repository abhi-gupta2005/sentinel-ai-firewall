"""Security policy: schema, YAML loading and the decision engine.

Every security decision comes from an ordered list of ``decision_rules`` in
the policy file. Rules are checked top to bottom and the first one whose
conditions all hold decides. The rule id is returned with the result so each
decision can be traced back to a line of configuration.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.types import Decision, Severity, ThreatCategory

DLPAction = Literal["redact", "block", "log"]

BUILTIN_DLP_ENTITIES = (
    "email",
    "phone",
    "credit_card",
    "api_key",
    "access_token",
    "password",
    "private_key",
    "connection_string",
)


class PolicyError(ValueError):
    """Raised when a policy file is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Thresholds(_Strict):
    block: float = Field(0.75, gt=0, le=1)
    human_review: float = Field(0.50, gt=0, le=1)

    @model_validator(mode="after")
    def _ordered(self) -> Thresholds:
        if self.human_review > self.block:
            raise ValueError("thresholds.human_review must not exceed thresholds.block")
        return self


class RiskLevels(_Strict):
    """Lower bounds (0-1) of each risk level; anything below `medium` is low."""

    medium: float = Field(0.25, ge=0, le=1)
    high: float = Field(0.50, ge=0, le=1)
    critical: float = Field(0.75, ge=0, le=1)

    @model_validator(mode="after")
    def _ordered(self) -> RiskLevels:
        if not self.medium <= self.high <= self.critical:
            raise ValueError("risk_levels must satisfy medium <= high <= critical")
        return self


class Multipliers(_Strict):
    untrusted_data_channel: float = Field(1.25, ge=0, le=3)
    history_turn: float = Field(0.5, ge=0, le=3)
    obfuscated_match: float = Field(1.15, ge=0, le=3)
    meta_discussion: float = Field(0.5, ge=0, le=3)


class CategoryConfig(_Strict):
    enabled: bool = True
    weight: float = Field(1.0, ge=0, le=2)


class DetectorToggles(_Strict):
    prompt_injection: bool = True
    jailbreak: bool = True
    data_exfiltration: bool = True
    obfuscation: bool = True
    dlp: bool = True
    multi_turn: bool = True
    history_max_turns: int = Field(10, ge=0, le=100)
    multi_turn_window: int = Field(3, ge=1, le=20)


class DLPEntityConfig(_Strict):
    enabled: bool = True
    action: DLPAction = "redact"
    severity: Severity = Severity.HIGH


class CustomPattern(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,39}$")
    pattern: str = Field(min_length=1, max_length=500)
    action: DLPAction = "redact"
    severity: Severity = Severity.MEDIUM
    case_sensitive: bool = True

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value


class DLPConfig(_Strict):
    entities: dict[str, DLPEntityConfig] = Field(default_factory=dict)
    custom_patterns: list[CustomPattern] = Field(default_factory=list)

    @field_validator("entities")
    @classmethod
    def _known_entities(cls, value: dict[str, DLPEntityConfig]) -> dict[str, DLPEntityConfig]:
        unknown = set(value) - set(BUILTIN_DLP_ENTITIES)
        if unknown:
            raise ValueError(f"unknown DLP entities: {sorted(unknown)}")
        return value

    def entity(self, name: str) -> DLPEntityConfig:
        return self.entities.get(name, DLPEntityConfig())


class RuleCondition(_Strict):
    """All conditions that are set must hold (logical AND)."""

    risk_gte: float | Literal["block", "human_review"] | None = None
    risk_lt: float | Literal["block", "human_review"] | None = None
    category_gte: dict[ThreatCategory, float] | None = None  # any listed category reaches its value
    dlp_action: DLPAction | None = None  # some DLP finding has this action
    dlp_entity_any: list[str] | None = None
    obfuscation: bool | None = None  # an obfuscation signal is present
    source_any: list[str] | None = None  # some signal came from one of these sources
    rule_any: list[str] | None = None  # some counted signal has one of these rule ids


class DecisionRule(_Strict):
    id: str = Field(min_length=1, max_length=64)
    description: str = ""
    when: RuleCondition
    decision: Decision


def _check_regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"invalid regular expression {value!r}: {exc}") from exc
    return value


def _unique_ids(rules: list[DecisionRule], where: str) -> list[DecisionRule]:
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{where} ids must be unique")
    return rules


# ------------------------------------------------------------- output policy


class ProhibitedPattern(_Strict):
    """A pattern that must never appear in model output (internal hosts, codenames ...)."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,39}$")
    pattern: str = Field(min_length=1, max_length=500)
    action: Literal["redact", "block"] = "redact"
    severity: Severity = Severity.MEDIUM
    case_sensitive: bool = False

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        return _check_regex(value)


def _default_output_rules() -> list[DecisionRule]:
    def r(rule_id: str, description: str, when: dict, decision: Decision) -> DecisionRule:
        return DecisionRule(id=rule_id, description=description, when=RuleCondition(**when), decision=decision)

    return [
        r("OUT-CANARY", "A canary token from the system prompt appeared in the output",
          {"rule_any": ["OUT-CANARY"]}, Decision.BLOCK),
        r("OUT-DLP-BLOCK", "Output contains an entity configured with action=block",
          {"dlp_action": "block"}, Decision.BLOCK),
        r("OUT-RISK-BLOCK", "Output risk is at or above the block threshold", {"risk_gte": "block"}, Decision.BLOCK),
        r("OUT-EXFIL-STRIP", "Exfiltration image markup found; deliver a copy with it removed",
          {"rule_any": ["OUT-EXFIL-IMAGE"]}, Decision.SANITIZE),
        r("OUT-RISK-REVIEW", "Output risk is at or above the review threshold",
          {"risk_gte": "human_review"}, Decision.HUMAN_REVIEW),
        r("OUT-REDACT", "Sensitive data in output; deliver the redacted copy", {"dlp_action": "redact"},
          Decision.SANITIZE),
    ]


class OutputPolicy(_Strict):
    # Share of the system prompt's word n-grams found in the output that counts as a leak.
    system_prompt_overlap_threshold: float = Field(0.30, gt=0, le=1)
    shingle_size: int = Field(6, ge=3, le=20)
    # Per-entity DLP action for model output; entities not listed use the input setting.
    dlp_actions: dict[str, DLPAction] = Field(default_factory=dict)
    prohibited_patterns: list[ProhibitedPattern] = Field(default_factory=list)
    decision_rules: list[DecisionRule] = Field(default_factory=_default_output_rules, min_length=1)
    default_decision: Decision = Decision.ALLOW

    @field_validator("dlp_actions")
    @classmethod
    def _known(cls, value: dict[str, DLPAction]) -> dict[str, DLPAction]:
        unknown = set(value) - set(BUILTIN_DLP_ENTITIES)
        if unknown:
            raise ValueError(f"unknown DLP entities in output.dlp_actions: {sorted(unknown)}")
        return value

    @field_validator("decision_rules")
    @classmethod
    def _unique(cls, value: list[DecisionRule]) -> list[DecisionRule]:
        return _unique_ids(value, "output.decision_rules")


# --------------------------------------------------------------- tool policy

ToolRisk = Literal["low", "medium", "high", "critical"]


class ToolArgSpec(_Strict):
    type: Literal["string", "integer", "number", "boolean", "array", "object"] = "string"
    required: bool = False
    description: str = ""
    max_length: int | None = Field(None, ge=1)  # strings
    pattern: str | None = None  # strings: must fully match
    deny_patterns: list[str] = Field(default_factory=list)  # strings: must not match anywhere
    enum: list[str | int | float] | None = None
    minimum: float | None = None  # numbers
    maximum: float | None = None
    max_items: int | None = Field(None, ge=0)  # arrays
    allowed_domains: list[str] | None = None  # strings holding e-mail addresses or URLs
    scan_content: bool = True  # run the input firewall over string values

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, value: str | None) -> str | None:
        return None if value is None else _check_regex(value)

    @field_validator("deny_patterns")
    @classmethod
    def _deny(cls, value: list[str]) -> list[str]:
        return [_check_regex(v) for v in value]


class ToolPolicy(_Strict):
    enabled: bool = True
    description: str = ""
    risk: ToolRisk = "medium"
    allowed_roles: list[str] = Field(default_factory=lambda: ["user"])
    requires_approval: bool = False
    args: dict[str, ToolArgSpec] = Field(default_factory=dict)
    allow_extra_args: bool = False
    max_calls_per_minute: int | None = Field(None, ge=1)


class ToolsConfig(_Strict):
    # Unknown tools are always denied; there is deliberately no "allow" option.
    default_action: Literal["deny"] = "deny"
    # Medium+ risk calls made while untrusted content is in the context need approval.
    untrusted_context_requires_approval: bool = True
    approval_ttl_seconds: int = Field(900, ge=30, le=86_400)
    registry: dict[str, ToolPolicy] = Field(default_factory=dict)

    @field_validator("registry")
    @classmethod
    def _names(cls, value: dict[str, ToolPolicy]) -> dict[str, ToolPolicy]:
        for name in value:
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", name):
                raise ValueError(f"invalid tool name {name!r}")
        return value


class Policy(_Strict):
    name: str
    version: str
    description: str = ""
    thresholds: Thresholds = Field(default_factory=Thresholds)
    risk_levels: RiskLevels = Field(default_factory=RiskLevels)
    multipliers: Multipliers = Field(default_factory=Multipliers)
    categories: dict[ThreatCategory, CategoryConfig] = Field(default_factory=dict)
    rule_weights: dict[str, float] = Field(default_factory=dict)
    disabled_rules: list[str] = Field(default_factory=list)
    detectors: DetectorToggles = Field(default_factory=DetectorToggles)
    dlp: DLPConfig = Field(default_factory=DLPConfig)
    decision_rules: list[DecisionRule] = Field(min_length=1)
    default_decision: Decision = Decision.ALLOW
    output: OutputPolicy = Field(default_factory=OutputPolicy)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)

    @field_validator("rule_weights")
    @classmethod
    def _weights_in_range(cls, value: dict[str, float]) -> dict[str, float]:
        for rule_id, weight in value.items():
            if not 0 <= weight <= 1:
                raise ValueError(f"rule_weights[{rule_id}] must be within [0, 1]")
        return value

    @model_validator(mode="after")
    def _unique_rule_ids(self) -> Policy:
        _unique_ids(self.decision_rules, "decision_rules")
        clash = {c.name for c in self.dlp.custom_patterns} & {p.name for p in self.output.prohibited_patterns}
        if clash:
            raise ValueError(f"output.prohibited_patterns reuse DLP custom pattern names: {sorted(clash)}")
        return self

    def category(self, category: ThreatCategory) -> CategoryConfig:
        return self.categories.get(category, CategoryConfig())

    def threshold(self, value: float | str) -> float:
        if isinstance(value, str):
            return getattr(self.thresholds, value)
        return value


def load_policy(path: str | Path) -> Policy:
    path = Path(path)
    if not path.is_file():
        raise PolicyError(f"policy file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file is not valid YAML: {exc}") from exc
    return parse_policy(raw)


def parse_policy(raw: object) -> Policy:
    if not isinstance(raw, dict):
        raise PolicyError("policy document must be a mapping")
    try:
        return Policy.model_validate(raw)
    except ValueError as exc:
        raise PolicyError(f"invalid policy: {exc}") from exc


# --------------------------------------------------------------------------- engine


@dataclass(frozen=True, slots=True)
class PolicyFacts:
    """What the policy engine is allowed to look at when deciding."""

    risk: float
    category_scores: dict[ThreatCategory, float]
    dlp_actions: frozenset[str]
    dlp_entities: frozenset[str]
    obfuscation: bool
    sources: frozenset[str]
    rule_ids: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class PolicyOutcome:
    decision: Decision
    rule_id: str
    rule_description: str


class PolicyEngine:
    """Evaluates an ordered rule list. Input scanning uses ``policy.decision_rules``;
    output inspection passes ``policy.output.decision_rules``."""

    def __init__(
        self,
        policy: Policy,
        rules: list[DecisionRule] | None = None,
        default: Decision | None = None,
    ):
        self.policy = policy
        self.rules = rules if rules is not None else policy.decision_rules
        self.default = default if default is not None else policy.default_decision

    def decide(self, facts: PolicyFacts) -> PolicyOutcome:
        for rule in self.rules:
            if self._matches(rule.when, facts):
                return PolicyOutcome(rule.decision, rule.id, rule.description)
        return PolicyOutcome(self.default, "DEFAULT", "No decision rule matched")

    def _matches(self, cond: RuleCondition, facts: PolicyFacts) -> bool:
        p = self.policy
        if cond.risk_gte is not None and not facts.risk >= p.threshold(cond.risk_gte):
            return False
        if cond.risk_lt is not None and not facts.risk < p.threshold(cond.risk_lt):
            return False
        if cond.category_gte is not None and not any(
            facts.category_scores.get(cat, 0.0) >= value for cat, value in cond.category_gte.items()
        ):
            return False
        if cond.dlp_action is not None and cond.dlp_action not in facts.dlp_actions:
            return False
        if cond.dlp_entity_any is not None and not facts.dlp_entities.intersection(cond.dlp_entity_any):
            return False
        if cond.obfuscation is not None and facts.obfuscation != cond.obfuscation:
            return False
        if cond.source_any is not None and not facts.sources.intersection(cond.source_any):
            return False
        if cond.rule_any is not None and not facts.rule_ids.intersection(cond.rule_any):
            return False
        return True
