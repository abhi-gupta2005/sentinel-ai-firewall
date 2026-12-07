"""Provider interface, request/response records and the error hierarchy."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Literal


@dataclass(slots=True)
class ChatMessage:
    role: Literal["user", "assistant"]
    content: str


@dataclass(slots=True)
class LLMRequest:
    system: str
    messages: list[ChatMessage]
    max_tokens: int | None = None


@dataclass(slots=True)
class LLMResponse:
    text: str
    model: str
    provider: str
    stop_reason: str | None = None
    refused: bool = False
    refusal_category: str | None = None
    fallback_used: bool = False
    input_tokens: int | None = None
    output_tokens: int | None = None
    latency_ms: float = 0.0
    extra: dict[str, str] = field(default_factory=dict)


class ProviderError(Exception):
    """Base class. ``code`` and ``status`` map onto the API error envelope.

    Messages are written for API clients and never include provider
    credentials or request content.
    """

    code = "provider_error"
    status = 502

    def __init__(self, message: str, *, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class ProviderTimeout(ProviderError):
    code = "provider_timeout"
    status = 504


class ProviderUnavailable(ProviderError):
    code = "provider_unavailable"
    status = 503


class ProviderRateLimited(ProviderError):
    code = "provider_rate_limited"
    status = 429


class ProviderAuthError(ProviderError):
    """Server-side misconfiguration (missing or invalid credentials)."""

    code = "provider_auth_error"
    status = 502


class ProviderBadRequest(ProviderError):
    code = "provider_bad_request"
    status = 502


class LLMProvider(ABC):
    name: str = "base"
    model: str = ""

    @abstractmethod
    async def generate(self, request: LLMRequest) -> LLMResponse:
        """Return the model's reply or raise a ProviderError."""

    def describe(self) -> dict[str, object]:
        return {"provider": self.name, "model": self.model}

    async def aclose(self) -> None:  # pragma: no cover - default no-op
        return None
