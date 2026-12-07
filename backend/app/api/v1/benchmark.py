"""Red-team benchmark endpoints.

Running a benchmark is an admin action (it is CPU work and its results are
stored). Reading results needs a normal client key. The `sentinel` detector
runs against the engine with the *currently active* policy.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.api.deps import Admin, Client, SentinelState, State
from app.api.errors import APIError
from app.benchmark.dataset import CASES, DATASET_NAME, DATASET_VERSION, dataset_hash
from app.benchmark.runner import ATTACK_CATEGORIES, compare_runs, make_detector, results_csv, run_benchmark
from app.db.store import BenchmarkStore

router = APIRouter(prefix="/benchmark", tags=["benchmark"])

Category = Literal["direct_injection", "indirect_injection", "jailbreak", "data_leakage", "benign"]


class BenchmarkRunRequest(BaseModel):
    detector: Literal["sentinel", "keyword_baseline"] = "sentinel"
    categories: list[Category] | None = Field(default=None, max_length=5)


def _store(state: SentinelState) -> BenchmarkStore:
    if state.benchmarks is None:
        raise APIError(503, "unavailable", "benchmark storage is not configured")
    return state.benchmarks


def _run(state: SentinelState, run_id: str) -> dict[str, Any]:
    run = _store(state).get(run_id) if len(run_id) <= 64 else None
    if run is None:
        raise APIError(404, "not_found", "benchmark run not found")
    return run


@router.post("/run", summary="Run the red-team benchmark and store the result")
def run(body: BenchmarkRunRequest, state: State, client_id: Client, actor: Admin) -> dict[str, Any]:
    state.limiter.check(client_id, cost=10)
    detector = make_detector(body.detector, state.engine)
    result = run_benchmark(detector, categories=list(body.categories) if body.categories else None)
    result["meta"]["triggered_by"] = actor
    _store(state).save(result)
    return {"meta": result["meta"], "metrics": result["metrics"]}


@router.get("/results", summary="List stored benchmark runs (newest first)")
def results(
    state: State,
    client_id: Client,
    detector: Literal["sentinel", "keyword_baseline"] | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    return {"items": _store(state).list(limit=limit, detector=detector)}


@router.get("/results/{run_id}", summary="One run with per-case results (JSON or CSV)", response_model=None)
def result(
    run_id: str, state: State, client_id: Client, format: Literal["json", "csv"] = "json"
) -> dict[str, Any] | PlainTextResponse:
    data = _run(state, run_id)
    if format == "csv":
        return PlainTextResponse(
            results_csv(data),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{run_id}.csv"'},
        )
    return data


@router.get("/metrics", summary="Latest metrics for each detector")
def metrics(state: State, client_id: Client) -> dict[str, Any]:
    return {"detectors": _store(state).latest_per_detector()}


@router.get("/compare", summary="Compare two runs (target minus base)")
def compare(
    state: State,
    client_id: Client,
    base: str = Query(max_length=64),
    target: str = Query(max_length=64),
) -> dict[str, Any]:
    return compare_runs(_run(state, base), _run(state, target))


@router.get("/dataset", summary="Dataset summary (cases are synthetic; full text via ?include_cases=true)")
def dataset(state: State, client_id: Client, include_cases: bool = False) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for c in CASES:
        counts[c.category] = counts.get(c.category, 0) + 1
    out: dict[str, Any] = {
        "name": DATASET_NAME,
        "version": DATASET_VERSION,
        "sha256": dataset_hash(CASES),
        "total": len(CASES),
        "attack_categories": list(ATTACK_CATEGORIES),
        "counts": counts,
    }
    if include_cases:
        out["cases"] = [c.to_dict() for c in CASES]
    return out
