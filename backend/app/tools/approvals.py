"""Human approvals for tool calls.

An approval is bound to one exact call: tool name, a hash of the canonical
arguments and the principal. It can be used once and expires. Changing any
argument after approval makes the approval invalid.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

ApprovalStatus = Literal["pending", "approved", "denied", "used", "expired"]
ConsumeOutcome = Literal["ok", "pending", "denied", "used", "expired", "mismatch", "not_found"]


def canonical_args(arguments: dict[str, Any]) -> str:
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def args_hash(tool_name: str, arguments: dict[str, Any], principal_id: str) -> str:
    payload = json.dumps([tool_name, principal_id, canonical_args(arguments)], ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def new_approval_id() -> str:
    return f"apr_{secrets.token_hex(12)}"


@dataclass(slots=True)
class ApprovalRecord:
    id: str
    tool_name: str
    args_hash: str
    principal_id: str
    request_id: str
    created_at: datetime
    expires_at: datetime
    status: ApprovalStatus = "pending"
    reasons: list[str] = field(default_factory=list)
    args_preview: str = ""
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str | None = None

    def effective_status(self, now: datetime) -> ApprovalStatus:
        if self.status in ("pending", "approved") and now >= self.expires_at:
            return "expired"
        return self.status


class ApprovalError(ValueError):
    pass


class ApprovalStore(Protocol):
    def create(
        self,
        *,
        tool_name: str,
        args_hash: str,
        principal_id: str,
        request_id: str,
        reasons: list[str],
        args_preview: str,
        ttl_seconds: int,
    ) -> ApprovalRecord: ...

    def get(self, approval_id: str) -> ApprovalRecord | None: ...

    def list(self, status: ApprovalStatus | None = None, limit: int = 100) -> list[ApprovalRecord]: ...

    def decide(self, approval_id: str, *, approve: bool, actor: str, note: str | None = None) -> ApprovalRecord: ...

    def consume(
        self, approval_id: str, *, tool_name: str, args_hash: str, principal_id: str
    ) -> tuple[ConsumeOutcome, ApprovalRecord | None]: ...


def check_consumable(
    record: ApprovalRecord | None, *, tool_name: str, args_hash: str, principal_id: str, now: datetime
) -> ConsumeOutcome:
    """Shared rules for using an approval (in-memory and database stores)."""
    if record is None:
        return "not_found"
    if (record.tool_name, record.args_hash, record.principal_id) != (tool_name, args_hash, principal_id):
        return "mismatch"
    status = record.effective_status(now)
    if status == "approved":
        return "ok"
    return status  # pending / denied / used / expired


class InMemoryApprovalStore:
    """Thread-safe store for tests and single-process use."""

    def __init__(self) -> None:
        self._items: dict[str, ApprovalRecord] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _now() -> datetime:
        return datetime.now(UTC)

    def create(self, *, tool_name, args_hash, principal_id, request_id, reasons, args_preview, ttl_seconds):
        now = self._now()
        record = ApprovalRecord(
            id=new_approval_id(),
            tool_name=tool_name,
            args_hash=args_hash,
            principal_id=principal_id,
            request_id=request_id,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            reasons=list(reasons),
            args_preview=args_preview,
        )
        with self._lock:
            self._items[record.id] = record
        return replace(record)

    def get(self, approval_id):
        with self._lock:
            record = self._items.get(approval_id)
            return replace(record) if record else None

    def list(self, status=None, limit=100):
        now = self._now()
        with self._lock:
            records = sorted(self._items.values(), key=lambda r: r.created_at, reverse=True)
            out = [replace(r) for r in records if status is None or r.effective_status(now) == status]
        return out[:limit]

    def decide(self, approval_id, *, approve, actor, note=None):
        with self._lock:
            record = self._items.get(approval_id)
            if record is None:
                raise ApprovalError("approval not found")
            if record.effective_status(self._now()) != "pending":
                raise ApprovalError(f"approval is {record.effective_status(self._now())}, not pending")
            record.status = "approved" if approve else "denied"
            record.decided_by = actor
            record.decided_at = self._now()
            record.note = note
            return replace(record)

    def consume(self, approval_id, *, tool_name, args_hash, principal_id):
        with self._lock:
            record = self._items.get(approval_id)
            outcome = check_consumable(
                record, tool_name=tool_name, args_hash=args_hash, principal_id=principal_id, now=self._now()
            )
            if outcome == "ok" and record is not None:
                record.status = "used"
            return outcome, (replace(record) if record else None)
