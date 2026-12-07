"""Response/request models used only by the HTTP layer."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.models import ContextDocument, ConversationTurn, OutputScanResult, ScanRequest, ScanResult

# ---------------------------------------------------------------- events


class EventSummary(BaseModel):
    request_id: str
    created_at: datetime
    kind: str
    decision: str
    risk_score: float
    risk_level: str
    categories: list[str]
    rule_ids: list[str]
    policy_rule_id: str
    latency_ms: float
    tool_name: str | None = None
    linked_request_id: str | None = None
    client_id: str | None = None
    preview: str | None = None


class EventDetail(EventSummary):
    policy_name: str
    policy_version: str
    details: dict[str, Any]
    linked_events: list[str] = []


class EventPage(BaseModel):
    items: list[EventSummary]
    total: int
    limit: int
    offset: int


class Overview(BaseModel):
    window_hours: int
    generated_at: datetime
    total_events: int
    all_time_events: int
    truncated: bool
    decisions: dict[str, int]
    kinds: dict[str, int]
    risk_levels: dict[str, int]
    flagged_events: int
    block_rate: float
    flag_rate: float
    top_categories: list[dict[str, Any]]
    top_rules: list[dict[str, Any]]
    risk_histogram: list[dict[str, Any]]
    latency_ms: dict[str, float]
    timeline: list[dict[str, Any]]
    recent_threats: list[EventSummary]
    pending_approvals: int


# -------------------------------------------------------------- approvals


class ApprovalOut(BaseModel):
    id: str
    tool_name: str
    principal_id: str
    request_id: str
    created_at: datetime
    expires_at: datetime
    status: str
    reasons: list[str]
    args_preview: str
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str | None = None


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Field(default=None, max_length=500)


# ----------------------------------------------------------------- config


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: dict[str, Any] | None = None
    yaml: str | None = Field(default=None, max_length=200_000)
    comment: str | None = Field(default=None, max_length=500)


class PolicyOut(BaseModel):
    policy: dict[str, Any]
    source: str
    name: str
    version: str


class PolicyValidation(BaseModel):
    valid: bool
    errors: list[str] = []
    name: str | None = None
    version: str | None = None
    changed_sections: list[str] = []


class ConfigChangeOut(BaseModel):
    id: int
    created_at: datetime
    actor: str
    action: str
    policy_name: str
    from_version: str | None
    to_version: str
    changed_sections: list[str]
    comment: str | None = None


class PolicyChangeResult(BaseModel):
    policy: PolicyOut
    change: ConfigChangeOut


# ------------------------------------------------------------------- chat


class ChatRequest(ScanRequest):
    """Same shape as a scan request; the server adds its own system prompt."""


class ChatResponse(BaseModel):
    status: Literal[
        "answered", "sanitized", "blocked_input", "review_input", "blocked_output", "review_output", "refused"
    ]
    reply: str | None = Field(description="Text safe to show the user, or null when withheld.")
    message: str
    provider: dict[str, Any]
    model: str | None = None
    fallback_used: bool = False
    llm_latency_ms: float | None = None
    input_scan: ScanResult
    output_scan: OutputScanResult | None = None


# ----------------------------------------------------------------- health


class Health(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    environment: str
    uptime_seconds: float
    policy: dict[str, str]
    provider: dict[str, Any]
    database: str
    auth: dict[str, bool]


class RuntimeConfig(BaseModel):
    environment: str
    provider: dict[str, Any]
    limits: dict[str, int]
    rate_limit: dict[str, int]
    auth: dict[str, bool]
    store_previews: bool
    cors_origins: list[str]


__all__ = [
    "ApprovalDecision",
    "ApprovalOut",
    "ChatRequest",
    "ChatResponse",
    "ConfigChangeOut",
    "ContextDocument",
    "ConversationTurn",
    "EventDetail",
    "EventPage",
    "EventSummary",
    "Health",
    "Overview",
    "PolicyChangeResult",
    "PolicyOut",
    "PolicyUpdate",
    "PolicyValidation",
    "RuntimeConfig",
]
