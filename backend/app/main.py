"""SENTINEL AI API.

Run:  uvicorn app.main:app --reload   (from the backend directory)
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.deps import SentinelState
from app.api.errors import install_error_handlers
from app.api.middleware import SecurityMiddleware
from app.api.security import RateLimiter
from app.api.v1 import api_router
from app.config import Settings, get_settings
from app.core.pipeline import FirewallEngine
from app.core.policy import Policy, PolicyError, load_policy, parse_policy
from app.db.session import create_db_engine, init_db, session_factory
from app.db.store import BenchmarkStore, ConfigStore, EventStore, SQLApprovalStore
from app.logging_config import configure_logging
from app.providers.base import LLMProvider
from app.providers.factory import create_provider
from app.tools.gateway import ToolGateway

log = logging.getLogger("sentinel.app")


def _initial_policy(settings: Settings, config: ConfigStore) -> tuple[Policy, str]:
    """The last policy applied through the API survives restarts, unless it was reset."""
    file_policy_path = settings.resolved_policy_path()
    latest = config.latest()
    if latest is not None and latest.action == "update":
        try:
            return parse_policy(latest.policy_json), "api"
        except PolicyError:
            log.warning("stored policy is invalid; falling back to the policy file", extra={"change_id": latest.id})
    return load_policy(file_policy_path), "file"


def _seed_benchmarks(state: SentinelState) -> None:
    """Run both detectors once so a fresh deployment has real results to show."""
    from app.benchmark.runner import make_detector, run_benchmark

    for name in ("keyword_baseline", "sentinel"):
        try:
            run = run_benchmark(make_detector(name, state.engine))
            run["meta"]["triggered_by"] = "startup"
            state.benchmarks.save(run)
        except Exception:  # noqa: BLE001
            log.exception("startup benchmark failed", extra={"detector": name})


def create_app(settings: Settings | None = None, *, provider: LLMProvider | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    if settings.is_production and not settings.client_api_keys():
        raise RuntimeError("SENTINEL_API_KEYS must be set when SENTINEL_ENVIRONMENT=production")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db_engine = create_db_engine(settings.resolved_database_url())
        init_db(db_engine)
        sessions = session_factory(db_engine)
        config_store = ConfigStore(sessions)
        policy, source = _initial_policy(settings, config_store)
        engine = FirewallEngine(policy)
        approvals = SQLApprovalStore(sessions)
        state = SentinelState(
            settings=settings,
            engine=engine,
            events=EventStore(sessions),
            approvals=approvals,
            config=config_store,
            gateway=ToolGateway(engine, approvals),
            provider=provider or create_provider(settings),
            limiter=RateLimiter(settings.rate_limit_per_minute, settings.rate_limit_burst),
            policy_source=source,
            db_engine=db_engine,
            benchmarks=BenchmarkStore(sessions),
        )
        app.state.sentinel = state
        if settings.benchmark_on_startup and not state.benchmarks.list(limit=1):
            _seed_benchmarks(state)
        if not settings.client_api_keys():
            log.warning("API keys are not configured: the API is open (development only)")
        log.info(
            "started",
            extra={"policy": policy.name, "policy_version": policy.version, "policy_source": source,
                   "provider": state.provider.name, "environment": settings.environment},
        )
        try:
            yield
        finally:
            await state.provider.aclose()
            db_engine.dispose()

    docs = not settings.is_production
    app = FastAPI(
        title="SENTINEL AI",
        version=__version__,
        description="LLM security firewall: prompt-injection, jailbreak and data-leak protection.",
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
    )
    install_error_handlers(app)
    app.include_router(api_router, prefix="/api/v1")
    app.add_middleware(SecurityMiddleware, max_body_bytes=settings.max_request_bytes)
    # Added last = outermost, so even 413/429 responses carry CORS headers.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Admin-Key", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
        max_age=600,
    )
    return app


app = create_app()
