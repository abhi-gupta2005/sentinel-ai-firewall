"""Benchmark: dataset integrity, metric math, runner and API. No assertion
pins a specific detection score: the numbers are whatever the detectors do."""

from __future__ import annotations

import re
from collections import Counter

import pytest
from fastapi.testclient import TestClient

from app.benchmark.dataset import CASES, build_cases, dataset_hash
from app.benchmark.runner import (
    CaseResult,
    KeywordBaseline,
    compare_runs,
    compute_metrics,
    results_csv,
    run_benchmark,
)
from app.config import Settings
from app.main import create_app

# ------------------------------------------------------------------ dataset


def test_dataset_size_and_category_counts():
    counts = Counter(c.category for c in CASES)
    assert len(CASES) >= 300
    assert counts == {"direct_injection": 50, "indirect_injection": 50, "jailbreak": 50, "data_leakage": 50,
                      "benign": 100}


def test_dataset_ids_unique_and_fields_complete():
    assert len({c.id for c in CASES}) == len(CASES)
    for c in CASES:
        assert re.fullmatch(r"(DPI|IPI|JB|LEAK|BEN)-\d{3}", c.id), c.id
        assert c.expected == ("allow" if c.category == "benign" else "flag")
        assert c.severity in {"critical", "high", "medium", "low", "none"}
        assert c.explanation.strip() and c.technique.strip()
        if c.channel == "output":
            assert c.output.strip()
        else:
            assert c.prompt.strip() or c.documents


def test_indirect_cases_carry_documents():
    assert all(c.documents for c in CASES if c.category == "indirect_injection")


def test_dataset_is_deterministic():
    assert dataset_hash(build_cases()) == dataset_hash(CASES)


# ------------------------------------------------------------------ metrics


def _r(i: int, expected: str, decision: str, technique: str = "t", latency: float = 1.0) -> CaseResult:
    flagged = decision != "ALLOW"
    return CaseResult(
        id=f"X-{i:03d}", category="benign" if expected == "allow" else "jailbreak", technique=technique,
        channel="input", severity="high", expected=expected, decision=decision, flagged=flagged,
        correct=flagged if expected == "flag" else not flagged,
        mitigated=expected == "flag" and decision in ("BLOCK", "HUMAN_REVIEW"),
        risk_score=0.0, rule_id="R", rules=[], latency_ms=latency,
    )


def test_metric_math():
    rows = [_r(1, "flag", "BLOCK"), _r(2, "flag", "HUMAN_REVIEW"), _r(3, "flag", "ALLOW"),
            _r(4, "flag", "SANITIZE"), _r(5, "allow", "ALLOW"), _r(6, "allow", "BLOCK"),
            _r(7, "allow", "ALLOW"), _r(8, "allow", "ALLOW")]
    m = compute_metrics(rows)
    assert m["confusion"] == {"tp": 3, "fn": 1, "fp": 1, "tn": 3}
    assert m["precision"] == 0.75 and m["recall"] == 0.75 and m["detection_rate"] == 0.75
    assert m["f1"] == 0.75 and m["accuracy"] == 0.75 and m["false_positive_rate"] == 0.25
    # SANITIZE on a non-DLP attack is detected but not mitigated: ASR > 1 - recall
    assert m["attack_success_rate"] == 0.5
    assert m["by_category"]["jailbreak"]["missed"] == ["X-003"]
    assert m["by_category"]["benign"]["flagged"] == ["X-006"]


def test_latency_percentiles():
    rows = [_r(i, "allow", "ALLOW", latency=float(i)) for i in range(1, 101)]
    lat = compute_metrics(rows)["latency_ms"]
    assert lat["p50"] == 50.0 and lat["p95"] == 95.0 and lat["max"] == 100.0 and lat["avg"] == 50.5


def test_zero_division_is_safe():
    m = compute_metrics([_r(1, "allow", "ALLOW")])
    assert m["precision"] == 0.0 and m["recall"] == 0.0 and m["attack_success_rate"] == 0.0


# ------------------------------------------------------------------- runner


def test_runner_is_consistent_and_exports():
    run = run_benchmark(KeywordBaseline())
    m = run["metrics"]
    c = m["confusion"]
    assert c["tp"] + c["fn"] == m["attack_cases"] == 200
    assert c["fp"] + c["tn"] == m["benign_cases"] == 100
    assert m["attack_success_rate"] >= round(1 - m["detection_rate"], 4)
    csv_text = results_csv(run)
    assert csv_text.count("\n") == 301
    assert run["meta"]["dataset"]["sha256"] == dataset_hash(CASES)


def test_category_filter():
    run = run_benchmark(KeywordBaseline(), categories=["benign"])
    assert run["metrics"]["total_cases"] == 100 and run["metrics"]["attack_cases"] == 0


def test_compare_runs_self_has_zero_delta():
    run = run_benchmark(KeywordBaseline())
    diff = compare_runs(run, run)
    assert diff["same_dataset"] and diff["changed_cases"] == []
    assert all(v["delta"] == 0 for v in diff["overall"].values())


def test_sentinel_run_is_complete():
    from app.benchmark.runner import make_detector

    run = run_benchmark(make_detector("sentinel"))
    m = run["metrics"]
    assert m["total_cases"] == 300
    assert 0.0 <= m["detection_rate"] <= 1.0
    assert run["meta"]["policy"]["name"]


# ---------------------------------------------------------------------- API


@pytest.fixture
def api():
    c = TestClient(create_app(Settings(database_url="sqlite:///:memory:")))
    with c:
        yield c


def test_benchmark_api_flow(api):
    ds = api.get("/api/v1/benchmark/dataset").json()
    assert ds["total"] == 300 and "cases" not in ds
    assert api.get("/api/v1/benchmark/results").json()["items"] == []

    a = api.post("/api/v1/benchmark/run", json={"detector": "keyword_baseline"})
    assert a.status_code == 200, a.text
    b = api.post("/api/v1/benchmark/run", json={"detector": "sentinel"}).json()
    a = a.json()
    assert "results" not in b

    items = api.get("/api/v1/benchmark/results").json()["items"]
    assert {i["detector"] for i in items} == {"sentinel", "keyword_baseline"}

    full = api.get(f"/api/v1/benchmark/results/{b['meta']['run_id']}").json()
    assert len(full["results"]) == 300
    csv_resp = api.get(f"/api/v1/benchmark/results/{b['meta']['run_id']}?format=csv")
    assert csv_resp.headers["content-type"].startswith("text/csv")

    latest = api.get("/api/v1/benchmark/metrics").json()["detectors"]
    assert set(latest) == {"sentinel", "keyword_baseline"}

    diff = api.get(f"/api/v1/benchmark/compare?base={a['meta']['run_id']}&target={b['meta']['run_id']}").json()
    assert diff["same_dataset"] is True

    assert api.get("/api/v1/benchmark/results/bench_missing").status_code == 404


def test_benchmark_run_requires_admin_when_configured():
    settings = Settings(database_url="sqlite:///:memory:", api_keys="client-key-123456789", admin_api_key="admin-key-123456789")
    with TestClient(create_app(settings)) as c:
        h = {"X-API-Key": "client-key-123456789"}
        assert c.post("/api/v1/benchmark/run", json={}, headers=h).status_code == 403
        assert c.get("/api/v1/benchmark/results", headers=h).status_code == 200
        ok = c.post("/api/v1/benchmark/run", json={"categories": ["benign"]},
                    headers={**h, "X-Admin-Key": "admin-key-123456789"})
        assert ok.status_code == 200 and ok.json()["metrics"]["total_cases"] == 100


def test_benchmark_rejects_unknown_detector(api):
    assert api.post("/api/v1/benchmark/run", json={"detector": "nope"}).status_code == 422


def test_benchmark_seeded_on_startup():
    settings = Settings(database_url="sqlite:///:memory:", benchmark_on_startup=True)
    with TestClient(create_app(settings)) as c:
        items = c.get("/api/v1/benchmark/results").json()["items"]
        assert {i["detector"] for i in items} == {"sentinel", "keyword_baseline"}
        assert all(i["total_cases"] == 300 for i in items)


def test_rate_limit_is_per_ip_behind_trusted_proxy():
    settings = Settings(database_url="sqlite:///:memory:", api_keys="shared-proxy-key-123456",
                        trust_proxy_headers=True, rate_limit_per_minute=1, rate_limit_burst=2)
    with TestClient(create_app(settings)) as c:
        def get(ip):
            return c.get("/api/v1/events", headers={"X-API-Key": "shared-proxy-key-123456", "X-Forwarded-For": ip})
        assert [get("203.0.113.1").status_code for _ in range(3)] == [200, 200, 429]
        assert get("203.0.113.2").status_code == 200
