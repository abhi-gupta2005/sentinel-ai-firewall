"""Request and response schemas for the tool-call gateway."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.config import get_settings
from app.core.models import ScanResultBase

MAX_ARG_DEPTH = 6


def _depth(value: Any, level: int = 0) -> int:
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level + 1)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level + 1)
    return level


class Principal(BaseModel):
    """The authenticated end user, as asserted by the calling application.

    SENTINEL does not authenticate end users; the application does, and it is
    responsible for passing the right roles. Roles never come from the model.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128)
    roles: list[str] = Field(default_factory=list, max_length=20)


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    principal: Principal
    untrusted_context: bool = Field(
        default=False,
        description="True when the model's context held untrusted content (documents, web pages, tool output).",
    )
    input_request_id: str | None = Field(default=None, max_length=64)
    approval_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _limits(self) -> ToolCallRequest:
        limit = get_settings().max_tool_args_chars
        try:
            encoded = json.dumps(self.arguments, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("arguments must be JSON-serialisable") from exc
        if len(encoded) > limit:
            raise ValueError(f"arguments exceed {limit} characters")
        if _depth(self.arguments) > MAX_ARG_DEPTH:
            raise ValueError(f"arguments are nested deeper than {MAX_ARG_DEPTH} levels")
        return self


class Violation(BaseModel):
    code: str
    message: str
    argument: str | None = None


class ApprovalInfo(BaseModel):
    approval_id: str
    status: Literal["pending", "approved", "denied", "used", "expired"]
    expires_at: datetime
    reasons: list[str]


class ToolCallResult(ScanResultBase):
    tool_name: str
    tool_risk: str | None = None
    violations: list[Violation]
    approval: ApprovalInfo | None = None
    args_fingerprint: str
    executed: Literal[False] = Field(
        default=False, description="SENTINEL never executes tools; the caller runs the tool only on ALLOW."
    )
