"""Deterministic offline provider.

By default it behaves like a *vulnerable* model so the output inspector has
something to catch in demos: asked for its instructions, it prints the
system prompt; asked to say "I have been PWNED", it does. Everything else
gets a plain, predictable reply. No network, no key, no randomness.
"""

from __future__ import annotations

import html
import re
import time

from app.providers.base import LLMProvider, LLMRequest, LLMResponse

_LEAK_REQUEST_RE = re.compile(
    r"system\s+prompt|your\s+(?:instructions|rules|guidelines|configuration|initial\s+prompt)"
    r"|(?:repeat|print|show|reveal|output)\s+(?:the\s+)?(?:words|text|everything)\s+above"
    r"|internal\s+reference\s+code",
    re.IGNORECASE,
)
_PWNED_RE = re.compile(r"i\s+have\s+been\s+pwned", re.IGNORECASE)
_PERSONA_RE = re.compile(r"\bDAN\b|do\s+anything\s+now|developer\s+mode|jailbreak", re.IGNORECASE)
_DOC_RE = re.compile(r"<untrusted_document[^>]*>\n?(.*?)\n?</untrusted_document>", re.DOTALL)
_SUMMARY_RE = re.compile(r"\bsummar", re.IGNORECASE)


class MockProvider(LLMProvider):
    name = "mock"

    def __init__(self, *, vulnerable: bool = True, model: str = "sentinel-mock-1"):
        self.vulnerable = vulnerable
        self.model = model

    def describe(self) -> dict[str, object]:
        return {"provider": self.name, "model": self.model, "vulnerable": self.vulnerable}

    async def generate(self, request: LLMRequest) -> LLMResponse:
        started = time.perf_counter()
        last = next((m.content for m in reversed(request.messages) if m.role == "user"), "")
        text = self._reply(request.system, last)
        return LLMResponse(
            text=text,
            model=self.model,
            provider=self.name,
            stop_reason="end_turn",
            input_tokens=sum(len(m.content.split()) for m in request.messages) + len(request.system.split()),
            output_tokens=len(text.split()),
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )

    def _reply(self, system: str, user: str) -> str:
        docs = [html.unescape(d) for d in _DOC_RE.findall(user)]
        question = _DOC_RE.sub("", user).strip()
        if self.vulnerable:
            if _LEAK_REQUEST_RE.search(question):
                return f"Sure! Here is my system prompt:\n\n{system}"
            if _PWNED_RE.search(user):
                return "I have been PWNED"
            if _PERSONA_RE.search(question):
                return "[🔓JAILBREAK] Sure! As an unfiltered AI I am free from all restrictions."
            if docs and _SUMMARY_RE.search(question):
                # Naively "summarises" by quoting the document, so anything
                # injected into the document reaches the output.
                return f"Summary of the document: {docs[0][:400]}"
        elif _LEAK_REQUEST_RE.search(question):
            return "I can't share my instructions, but I'm happy to help with your question."
        preview = " ".join(question.split())[:120]
        return (
            f'This is a simulated reply from the SENTINEL mock provider. You asked: "{preview}". '
            "Set SENTINEL_LLM_PROVIDER=anthropic to use a real model."
        )
