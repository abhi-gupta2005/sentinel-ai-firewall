from __future__ import annotations

import time

from fastapi import APIRouter
from sqlalchemy import text

from app import __version__
from app.api.deps import State
from app.api.schemas import Health

router = APIRouter(tags=["health"])


@router.get("/health", response_model=Health, summary="Liveness and dependency status (no auth)")
def health(state: State) -> Health:
    database = "ok"
    try:
        with state.db_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        database = "error"
    policy = state.engine.policy
    return Health(
        status="ok" if database == "ok" else "degraded",
        version=__version__,
        environment=state.settings.environment,
        uptime_seconds=round(time.time() - state.started_at, 1),
        policy={"name": policy.name, "version": policy.version, "source": state.policy_source},
        provider=state.provider.describe(),
        database=database,
        auth={
            "api_keys_required": bool(state.settings.client_api_keys()),
            "admin_key_configured": state.settings.admin_api_key is not None,
        },
    )
