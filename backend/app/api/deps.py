"""Application state container and FastAPI dependencies."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, Request

from app.api.security import RateLimiter, authenticate_client, authorize_admin, client_ip
from app.config import Settings
from app.core.models import ScanResultBase
from app.core.pipeline import FirewallEngine
from app.db.store import BenchmarkStore, ConfigStore, EventKind, EventStore, SQLApprovalStore
from app.detectors.dlp import mask_secrets
from app.providers.base import LLMProvider
from app.tools.gateway import ToolGateway

log = logging.getLogger("sentinel.api")


@dataclass(slots=True)
class SentinelState:
    settings: Settings
    engine: FirewallEngine
    events: EventStore
    approvals: SQLApprovalStore
    config: ConfigStore
    gateway: ToolGateway
    provider: LLMProvider
    limiter: RateLimiter
    policy_source: str = "file"
    started_at: float = field(default_factory=time.time)
    db_engine: Any = None
    benchmarks: BenchmarkStore | None = None

    def preview(self, text: str | None) -> str | None:
        """Short, secret-masked preview, or None when previews are disabled."""
        if not text or not self.settings.store_previews or self.settings.preview_chars == 0:
            return None
        flat = " ".join(mask_secrets(text).split())
        limit = self.settings.preview_chars
        return flat if len(flat) <= limit else flat[: limit - 1] + "…"

    def record(self, kind: EventKind, result: ScanResultBase, **kwargs: Any) -> None:
        """Persist an event. A storage failure is logged, never turned into a request failure."""
        try:
            self.events.record(kind, result, **kwargs)
        except Exception:  # noqa: BLE001
            log.exception("failed to record security event", extra={"request_id": result.request_id})
        log.info(
            "decision",
            extra={
                "kind": kind,
                "request_id": result.request_id,
                "decision": str(result.decision),
                "risk": result.risk_score,
                "rule": result.applied_policy.rule_id,
                "client": kwargs.get("client_id"),
                "latency_ms": result.latency_ms,
            },
        )


def get_state(request: Request) -> SentinelState:
    return request.app.state.sentinel


State = Annotated[SentinelState, Depends(get_state)]


def client(request: Request, state: State) -> str:
    """Authenticate and rate-limit. Returns the anonymised client id."""
    client_id = authenticate_client(request, state.settings)
    bucket = client_id
    if state.settings.trust_proxy_headers and client_id.startswith("key:"):
        # Behind a trusted proxy that shares one key (the dashboard), limit per end-user IP.
        bucket = f"{client_id}|ip:{client_ip(request, state.settings)}"
    state.limiter.check(bucket)
    return client_id


def admin(request: Request, state: State, client_id: Annotated[str, Depends(client)]) -> str:
    return authorize_admin(request, state.settings)


Client = Annotated[str, Depends(client)]
Admin = Annotated[str, Depends(admin)]
