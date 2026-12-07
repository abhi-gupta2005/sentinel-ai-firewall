"""Request and response schemas for input and output scanning (shared by the API layer)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.config import get_settings
from app.core.types import Decision, RiskLevel, Severity, Source, ThreatCategory

_CONTROL_CHARS = {chr(c) for c in range(0x00, 0x09)} | {"\x0b", "\x0c"} | {chr(c) for c in range(0x0E, 0x20)}


def _has_control_chars(text: str) -> bool:
    return any(c in _CONTROL_CHARS for c in text)


class ContextDocument(BaseModel):
    """Untrusted content the application wants to pass to the model as data."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = Field(default=None, max_length=128)
    content: str = Field(min_length=1)
    source: Literal["document", "retrieved", "tool_output"] = "document"


class ConversationTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, description="The current user message (untrusted).")
    context_documents: list[ContextDocument] = Field(default_factory=list)
    conversation_history: list[ConversationTurn] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)

    @model_validator(mode="after")
    def _enforce_limits(self) -> ScanRequest:
        s = get_settings()
        if len(self.prompt) > s.max_prompt_chars:
            raise ValueError(f"prompt exceeds {s.max_prompt_chars} characters")
        if len(self.context_documents) > s.max_documents:
            raise ValueError(f"at most {s.max_documents} context documents are allowed")
        if len(self.conversation_history) > s.max_history_turns:
            raise ValueError(f"at most {s.max_history_turns} history turns are allowed")
        total = len(self.prompt)
        for i, doc in enumerate(self.context_documents):
            if len(doc.content) > s.max_document_chars:
                raise ValueError(f"context_documents[{i}] exceeds {s.max_document_chars} characters")
            total += len(doc.content)
        for turn in self.conversation_history:
            total += len(turn.content)
        if total > s.max_total_chars:
            raise ValueError(f"request text exceeds {s.max_total_chars} characters in total")
        for key, value in self.metadata.items():
            if len(key) > 64 or len(value) > 256:
                raise ValueError("metadata keys are limited to 64 and values to 256 characters")
        texts = [self.prompt, *(d.content for d in self.context_documents), *(t.content for t in self.conversation_history)]
        if any(_has_control_chars(t) for t in texts):
            raise ValueError("text contains disallowed control characters")
        return self


class Reason(BaseModel):
    rule_id: str
    category: ThreatCategory
    description: str
    segment: str
    source: Source
    view: str
    evidence: str
    base_weight: float
    weight: float
    obfuscated: bool
    meta_discussion: bool


class Threat(BaseModel):
    category: ThreatCategory
    score: float = Field(description="0-100")
    severity: Severity
    signals: int


class DLPFindingOut(BaseModel):
    entity: str
    label: str
    segment: str
    action: str
    severity: Severity
    length: int
    fingerprint: str
    encoded: bool = False


class AppliedPolicy(BaseModel):
    name: str
    version: str
    rule_id: str
    rule_description: str


class SanitizedDocument(BaseModel):
    id: str
    content: str


class ScanResultBase(BaseModel):
    request_id: str
    timestamp: datetime
    decision: Decision
    risk_score: float = Field(description="Overall risk, 0-100")
    risk_level: RiskLevel
    threats: list[Threat]
    reasons: list[Reason]
    applied_policy: AppliedPolicy
    dlp_findings: list[DLPFindingOut]
    latency_ms: float


class ScanResult(ScanResultBase):
    obfuscation_techniques: list[str]
    sanitized_prompt: str | None = None
    sanitized_documents: list[SanitizedDocument] | None = None


# ------------------------------------------------------------------ output


class ScanOutputRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output: str = Field(min_length=1, description="The model response to inspect.")
    system_prompt: str | None = Field(
        default=None, description="The application's system prompt, used to detect verbatim leaks."
    )
    use_server_system_prompt: bool = Field(
        default=False,
        description="Compare against the server's configured system prompt (when system_prompt is not given).",
    )
    canary_tokens: list[str] = Field(default_factory=list, max_length=10)
    input_request_id: str | None = Field(default=None, max_length=64, description="Links to an input scan.")
    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)

    @model_validator(mode="after")
    def _enforce_limits(self) -> ScanOutputRequest:
        s = get_settings()
        if len(self.output) > s.max_output_chars:
            raise ValueError(f"output exceeds {s.max_output_chars} characters")
        if self.system_prompt is not None and len(self.system_prompt) > s.max_prompt_chars:
            raise ValueError(f"system_prompt exceeds {s.max_prompt_chars} characters")
        for token in self.canary_tokens:
            if not 8 <= len(token) <= 200:
                raise ValueError("canary tokens must be 8-200 characters long")
        for key, value in self.metadata.items():
            if len(key) > 64 or len(value) > 256:
                raise ValueError("metadata keys are limited to 64 and values to 256 characters")
        if _has_control_chars(self.output) or (self.system_prompt and _has_control_chars(self.system_prompt)):
            raise ValueError("text contains disallowed control characters")
        return self


class OutputScanResult(ScanResultBase):
    input_request_id: str | None = None
    sanitized_output: str | None = Field(
        default=None, description="Copy with sensitive data redacted and exfiltration markup removed."
    )
    system_prompt_overlap: float | None = Field(default=None, description="0-1 share of system-prompt n-grams")
    canary_leaked: bool = False
    checks: list[str]
