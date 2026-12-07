from fastapi import APIRouter

from app.api.v1 import approvals, benchmark, config, events, firewall, gateway, health

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(firewall.router)
api_router.include_router(gateway.router)
api_router.include_router(events.router)
api_router.include_router(approvals.router)
api_router.include_router(config.router)
api_router.include_router(benchmark.router)
