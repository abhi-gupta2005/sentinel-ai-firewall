from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Query

from app.api.deps import Client, State
from app.api.errors import APIError
from app.api.schemas import EventDetail, EventPage, Overview
from app.core.types import Decision, RiskLevel, ThreatCategory
from app.db.store import EventFilter

router = APIRouter(tags=["events"])


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@router.get("/events", response_model=EventPage, summary="List security events (newest first)")
def list_events(
    state: State,
    client_id: Client,
    kind: Literal["input", "output", "tool_call"] | None = None,
    decision: Decision | None = None,
    risk_level: RiskLevel | None = None,
    category: ThreatCategory | None = None,
    q: str | None = Query(default=None, max_length=100, description="Search request id, tool, rule id or preview"),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
) -> EventPage:
    f = EventFilter(
        kind=kind,
        decision=decision.value if decision else None,
        risk_level=risk_level.value if risk_level else None,
        category=category.value if category else None,
        query=q.strip() if q and q.strip() else None,
        since=_utc(since),
        until=_utc(until),
    )
    items, total = state.events.list(f, limit=limit, offset=offset)
    return EventPage(items=items, total=total, limit=limit, offset=offset)


@router.get("/events/{request_id}", response_model=EventDetail, summary="One event with its full explanation")
def get_event(request_id: str, state: State, client_id: Client) -> EventDetail:
    if len(request_id) > 64:
        raise APIError(404, "not_found", "event not found")
    event = state.events.get(request_id)
    if event is None:
        raise APIError(404, "not_found", "event not found")
    return EventDetail(**event)


@router.get("/analytics/overview", response_model=Overview, summary="Aggregates for the SOC overview")
def overview(state: State, client_id: Client, hours: int = Query(default=24, ge=1, le=720)) -> Overview:
    return Overview(**state.events.overview(hours=hours))
