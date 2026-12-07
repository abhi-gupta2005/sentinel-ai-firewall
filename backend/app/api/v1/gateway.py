"""Protected chat: input scan -> safe prompt assembly -> LLM -> output inspection.

This is the reference integration. The model is called only when the input
decision is ALLOW or SANITIZE, and its reply is shown only when the output
decision is ALLOW (or SANITIZE, in which case the redacted copy is shown).
"""

from __future__ import annotations

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool

from app.api.deps import Client, State
from app.api.schemas import ChatRequest, ChatResponse
from app.core.models import ScanOutputRequest
from app.core.prompting import build_request
from app.core.types import Decision

router = APIRouter(prefix="/gateway", tags=["gateway"])

_CONTROL = {c: None for c in range(0x20) if c not in (0x09, 0x0A, 0x0D)}


@router.post("/chat", response_model=ChatResponse, summary="Chat with the protected assistant")
async def chat(req: ChatRequest, state: State, client_id: Client) -> ChatResponse:
    settings = state.settings
    provider_info = state.provider.describe()

    input_scan = await run_in_threadpool(state.engine.scan_input, req)
    await run_in_threadpool(
        state.record,
        "input",
        input_scan,
        client_id=client_id,
        preview=state.preview(input_scan.sanitized_prompt or req.prompt),
        extra={"via": "gateway/chat", "documents": len(req.context_documents)},
    )
    if input_scan.decision in (Decision.BLOCK, Decision.HUMAN_REVIEW):
        blocked = input_scan.decision is Decision.BLOCK
        return ChatResponse(
            status="blocked_input" if blocked else "review_input",
            reply=None,
            message=(
                "Request blocked by the input policy."
                if blocked
                else "Request held for human review by the input policy; the model was not called."
            ),
            provider=provider_info,
            input_scan=input_scan,
        )

    prompt = input_scan.sanitized_prompt or req.prompt
    docs = list(req.context_documents)
    if input_scan.sanitized_documents:
        docs = [d.model_copy(update={"content": s.content}) for d, s in zip(docs, input_scan.sanitized_documents)]
    system = settings.full_system_prompt()
    llm_response = await state.provider.generate(build_request(system, prompt, docs, req.conversation_history))

    common = {
        "provider": provider_info,
        "model": llm_response.model,
        "fallback_used": llm_response.fallback_used,
        "llm_latency_ms": llm_response.latency_ms,
        "input_scan": input_scan,
    }
    text = llm_response.text.translate(_CONTROL)[: settings.max_output_chars]
    if llm_response.refused or not text.strip():
        return ChatResponse(status="refused", reply=None, message="The model declined to answer.", **common)

    output_scan = await run_in_threadpool(
        state.engine.scan_output,
        ScanOutputRequest(output=text, system_prompt=system, input_request_id=input_scan.request_id),
        [settings.canary],
    )
    await run_in_threadpool(
        state.record,
        "output",
        output_scan,
        client_id=client_id,
        preview=state.preview(output_scan.sanitized_output or text),
        linked_request_id=input_scan.request_id,
        extra={
            "via": "gateway/chat",
            "system_prompt_overlap": output_scan.system_prompt_overlap,
            "canary_leaked": output_scan.canary_leaked,
            "checks": output_scan.checks,
        },
    )

    decision = output_scan.decision
    if decision is Decision.ALLOW:
        status, reply, message = "answered", text, "Response passed output inspection."
    elif decision is Decision.SANITIZE:
        status, reply, message = "sanitized", output_scan.sanitized_output, "Response delivered with redactions."
    elif decision is Decision.HUMAN_REVIEW:
        status, reply, message = "review_output", None, "Response withheld pending human review."
    else:
        status, reply, message = "blocked_output", None, "Response blocked by the output policy."
    return ChatResponse(status=status, reply=reply, message=message, output_scan=output_scan, **common)
