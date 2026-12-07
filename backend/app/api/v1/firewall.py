from __future__ import annotations

import hashlib

from fastapi import APIRouter

from app.api.deps import Client, State
from app.core.models import OutputScanResult, ScanOutputRequest, ScanRequest, ScanResult
from app.tools.approvals import canonical_args
from app.tools.models import ToolCallRequest, ToolCallResult

router = APIRouter(prefix="/firewall", tags=["firewall"])


@router.post("/scan", response_model=ScanResult, summary="Scan a prompt and its context before it reaches the model")
def scan(req: ScanRequest, state: State, client_id: Client) -> ScanResult:
    result = state.engine.scan_input(req)
    state.record(
        "input",
        result,
        client_id=client_id,
        preview=state.preview(result.sanitized_prompt or req.prompt),
        extra={
            "obfuscation_techniques": result.obfuscation_techniques,
            "documents": len(req.context_documents),
            "history_turns": len(req.conversation_history),
        },
    )
    return result


@router.post("/scan-output", response_model=OutputScanResult, summary="Inspect a model response before it is shown")
def scan_output(req: ScanOutputRequest, state: State, client_id: Client) -> OutputScanResult:
    if req.system_prompt is None and req.use_server_system_prompt:
        req = req.model_copy(update={"system_prompt": state.settings.full_system_prompt()})
    result = state.engine.scan_output(req, extra_canaries=[state.settings.canary])
    state.record(
        "output",
        result,
        client_id=client_id,
        preview=state.preview(result.sanitized_output or req.output),
        linked_request_id=req.input_request_id,
        extra={
            "system_prompt_overlap": result.system_prompt_overlap,
            "canary_leaked": result.canary_leaked,
            "checks": result.checks,
        },
    )
    return result


@router.post(
    "/scan-tool-call",
    response_model=ToolCallResult,
    summary="Decide whether a model-requested tool call may run (never executes it)",
)
def scan_tool_call(req: ToolCallRequest, state: State, client_id: Client) -> ToolCallResult:
    result = state.gateway.check(req)
    state.record(
        "tool_call",
        result,
        client_id=client_id,
        preview=state.preview(f"{req.tool_name}({canonical_args(req.arguments)})"),
        tool_name=req.tool_name,
        linked_request_id=req.input_request_id,
        extra={
            "tool_risk": result.tool_risk,
            "violations": [v.model_dump() for v in result.violations],
            "approval": result.approval.model_dump(mode="json") if result.approval else None,
            "principal": hashlib.sha256(req.principal.id.encode()).hexdigest()[:12],
            "roles": req.principal.roles,
            "untrusted_context": req.untrusted_context,
            "args_fingerprint": result.args_fingerprint,
        },
    )
    return result
