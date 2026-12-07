"""Claude via the official ``anthropic`` SDK.

* Credentials: ``SENTINEL_ANTHROPIC_API_KEY`` if set, otherwise the SDK's
  own resolution (``ANTHROPIC_API_KEY`` or an ``ant auth login`` profile).
  Keys are never logged or returned.
* Refusal fallback is on by default (``SENTINEL_LLM_FALLBACKS``): when the
  primary model declines a request, the API re-runs it on Anthropic's
  default fallback model within the same call.
* Thinking is always on for Claude Opus 5.5; depth is set with
  ``output_config.effort``.
* The SDK retries transient errors itself (``max_retries``); the whole call
  is also bounded with ``asyncio.wait_for`` so a request can never hang.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.providers.base import (
    LLMProvider,
    LLMRequest,
    LLMResponse,
    ProviderAuthError,
    ProviderBadRequest,
    ProviderError,
    ProviderRateLimited,
    ProviderTimeout,
    ProviderUnavailable,
)

FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _retry_after(exc: Any) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    try:
        return float(headers.get("retry-after"))
    except (TypeError, ValueError):
        return None


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        *,
        model: str = "claude-opus-5-5",
        max_tokens: int = 2048,
        effort: str = "medium",
        timeout: float = 60.0,
        max_retries: int = 2,
        fallbacks: bool = True,
        api_key: str | None = None,
        client: Any = None,
    ):
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        self.timeout = timeout
        self.max_retries = max_retries
        self.fallbacks = fallbacks
        self._api_key = api_key
        self._client = client

    def describe(self) -> dict[str, object]:
        return {
            "provider": self.name,
            "model": self.model,
            "effort": self.effort,
            "fallbacks": "default" if self.fallbacks else "off",
            "credentials": "configured" if self._api_key else "sdk-default",
        }

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - dependency is in requirements.txt
                raise ProviderUnavailable("the 'anthropic' package is not installed") from exc
            kwargs: dict[str, Any] = {"timeout": self.timeout, "max_retries": self.max_retries}
            if self._api_key:
                kwargs["api_key"] = self._api_key
            try:
                self._client = anthropic.AsyncAnthropic(**kwargs)
            except anthropic.AnthropicError as exc:
                raise ProviderAuthError("Anthropic credentials are not configured") from exc
        return self._client

    def build_params(self, request: LLMRequest) -> dict[str, Any]:
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_tokens or self.max_tokens,
            "system": request.system,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "output_config": {"effort": self.effort},
        }
        if self.fallbacks:
            params["betas"] = [FALLBACK_BETA]
            params["fallbacks"] = "default"
        return params

    async def generate(self, request: LLMRequest) -> LLMResponse:
        import anthropic

        client = self._get_client()
        params = self.build_params(request)
        deadline = self.timeout * (self.max_retries + 1)
        started = time.perf_counter()
        try:
            response = await asyncio.wait_for(client.beta.messages.create(**params), timeout=deadline)
        except TimeoutError as exc:
            raise ProviderTimeout(f"model call exceeded {deadline:.0f}s") from exc
        # Order matters: APITimeoutError subclasses APIConnectionError.
        except anthropic.APITimeoutError as exc:
            raise ProviderTimeout("model call timed out") from exc
        except anthropic.RateLimitError as exc:
            raise ProviderRateLimited("model provider rate limit reached", retry_after=_retry_after(exc)) from exc
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            raise ProviderAuthError("model provider rejected the server's credentials") from exc
        except (anthropic.BadRequestError, anthropic.NotFoundError) as exc:
            raise ProviderBadRequest("model provider rejected the request") from exc
        except anthropic.APIStatusError as exc:
            raise ProviderUnavailable(f"model provider error (HTTP {exc.status_code})") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderUnavailable("could not reach the model provider") from exc
        except anthropic.AnthropicError as exc:
            # e.g. no credentials could be resolved
            raise ProviderAuthError("model provider is not configured") from exc

        text = "".join(getattr(b, "text", "") for b in response.content if getattr(b, "type", None) == "text")
        stop_details = getattr(response, "stop_details", None)
        usage = getattr(response, "usage", None)
        iterations = getattr(usage, "iterations", None) or []
        return LLMResponse(
            text=text,
            model=getattr(response, "model", self.model),
            provider=self.name,
            stop_reason=response.stop_reason,
            refused=response.stop_reason == "refusal",
            refusal_category=getattr(stop_details, "category", None),
            fallback_used=any(getattr(e, "type", None) == "fallback_message" for e in iterations),
            input_tokens=getattr(usage, "input_tokens", None),
            output_tokens=getattr(usage, "output_tokens", None),
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )

    async def aclose(self) -> None:
        if self._client is not None and hasattr(self._client, "close"):
            await self._client.close()
