from __future__ import annotations

from app.config import Settings
from app.providers.anthropic_provider import AnthropicProvider
from app.providers.base import LLMProvider
from app.providers.mock import MockProvider


def create_provider(settings: Settings) -> LLMProvider:
    if settings.llm_provider == "anthropic":
        key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
        return AnthropicProvider(
            model=settings.llm_model,
            max_tokens=settings.llm_max_tokens,
            effort=settings.llm_effort,
            timeout=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            fallbacks=settings.llm_fallbacks,
            api_key=key,
        )
    return MockProvider()
