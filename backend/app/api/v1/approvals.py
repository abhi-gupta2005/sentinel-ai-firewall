from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Query

from app.api.deps import Admin, Client, State
from app.api.errors import APIError
from app.api.schemas import ApprovalDecision, ApprovalOut
from app.tools.approvals import ApprovalRecord

router = APIRouter(prefix="/approvals", tags=["approvals"])
log = logging.getLogger("sentinel.audit")


def _out(record: ApprovalRecord) -> ApprovalOut:
    data = asdict(record)
    data.pop("args_hash")
    data["status"] = record.effective_status(datetime.now(UTC))
    return ApprovalOut(**data)


@router.get("", response_model=list[ApprovalOut], summary="Tool-call approvals")
def list_approvals(
    state: State,
    client_id: Client,
    status: Literal["pending", "approved", "denied", "used", "expired"] | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[ApprovalOut]:
    return [_out(r) for r in state.approvals.list(status=status, limit=limit)]


@router.get("/{approval_id}", response_model=ApprovalOut)
def get_approval(approval_id: str, state: State, client_id: Client) -> ApprovalOut:
    record = state.approvals.get(approval_id[:64])
    if record is None:
        raise APIError(404, "not_found", "approval not found")
    return _out(record)


def _decide(approval_id: str, approve: bool, body: ApprovalDecision | None, state: State, actor: str) -> ApprovalOut:
    record = state.approvals.decide(approval_id[:64], approve=approve, actor=actor, note=body.note if body else None)
    log.info(
        "approval decided",
        extra={"approval_id": record.id, "tool": record.tool_name, "approved": approve, "actor": actor},
    )
    return _out(record)


@router.post("/{approval_id}/approve", response_model=ApprovalOut, summary="Approve a pending tool call (admin)")
def approve(approval_id: str, state: State, actor: Admin, body: ApprovalDecision | None = None) -> ApprovalOut:
    return _decide(approval_id, True, body, state, actor)


@router.post("/{approval_id}/deny", response_model=ApprovalOut, summary="Deny a pending tool call (admin)")
def deny(approval_id: str, state: State, actor: Admin, body: ApprovalDecision | None = None) -> ApprovalOut:
    return _decide(approval_id, False, body, state, actor)
