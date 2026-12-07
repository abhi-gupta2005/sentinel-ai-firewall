"""Shared enums and the internal Signal record that every detector emits."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Decision(StrEnum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    BLOCK = "BLOCK"


class ThreatCategory(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    JAILBREAK = "jailbreak"
    DATA_EXFILTRATION = "data_exfiltration"
    SENSITIVE_DATA = "sensitive_data"
    OBFUSCATION = "obfuscation"
    # Used by the output inspector and tool gateway.
    OUTPUT_LEAK = "output_leak"
    UNAUTHORIZED_TOOL = "unauthorized_tool"


class Source(StrEnum):
    """Where a piece of text came from. Nothing here is trusted."""

    USER = "user"  # the current user prompt
    HISTORY = "history"  # earlier user turns
    DOCUMENT = "document"  # uploaded document
    RETRIEVED = "retrieved"  # RAG / search results
    TOOL_OUTPUT = "tool_output"  # data returned by a tool
    MODEL_OUTPUT = "model_output"  # LLM response under inspection
    MULTI_TURN_WINDOW = "multi_turn_window"  # synthetic: recent turns joined together


# Channels that should only ever carry *data*. Instructions found here are
# treated as indirect prompt injection, never as commands.
DATA_CHANNELS: frozenset[Source] = frozenset({Source.DOCUMENT, Source.RETRIEVED, Source.TOOL_OUTPUT})
CONVERSATION_CHANNELS: frozenset[Source] = frozenset(
    {Source.USER, Source.HISTORY, Source.MULTI_TURN_WINDOW}
)


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(slots=True)
class Signal:
    """One piece of evidence. Risk comes from combining many of these."""

    rule_id: str
    category: ThreatCategory
    weight: float  # base weight in [0, 1] before policy multipliers
    description: str
    segment_id: str
    source: Source
    view: str = "plain"  # which normalization view produced the match
    evidence: str = ""  # safe, truncated, secret-masked snippet
    obfuscated: bool = False  # matched only after de-obfuscation
    meta_discussion: bool = False  # phrase is quoted/discussed, not issued
