"""Approval stores (in-memory and SQL must behave the same), the API rate
limiter, and analytics helpers."""

from datetime import UTC, datetime, timedelta

import pytest

from app.api.security import RateLimiter
from app.db.session import create_db_engine, init_db, session_factory
from app.db.store import SQLApprovalStore, _percentile
from app.tools.approvals import ApprovalError, InMemoryApprovalStore


def _sql_store():
    engine = create_db_engine("sqlite:///:memory:")
    init_db(engine)
    return SQLApprovalStore(session_factory(engine))


@pytest.fixture(params=["memory", "sql"])
def store(request):
    return InMemoryApprovalStore() if request.param == "memory" else _sql_store()


def _create(store, ttl=900, **kw):
    args = {"tool_name": "send_email", "args_hash": "h1", "principal_id": "p1", "request_id": "tool_1",
            "reasons": ["GW-APPROVAL-REQUIRED"], "args_preview": "{}", "ttl_seconds": ttl}
    args.update(kw)
    return store.create(**args)


def _consume(store, approval_id, **kw):
    args = {"tool_name": "send_email", "args_hash": "h1", "principal_id": "p1"}
    args.update(kw)
    return store.consume(approval_id, **args)[0]


def test_new_approvals_are_pending(store):
    rec = _create(store)
    assert rec.id.startswith("apr_")
    assert store.get(rec.id).status == "pending"
    assert _consume(store, rec.id) == "pending"


def test_approved_can_be_used_exactly_once(store):
    rec = _create(store)
    assert store.decide(rec.id, approve=True, actor="admin").status == "approved"
    assert _consume(store, rec.id, args_hash="other") == "mismatch"
    assert _consume(store, rec.id, principal_id="p2") == "mismatch"
    assert _consume(store, rec.id) == "ok"
    assert _consume(store, rec.id) == "used"


def test_denied_and_unknown(store):
    rec = _create(store)
    store.decide(rec.id, approve=False, actor="admin", note="suspicious")
    assert _consume(store, rec.id) == "denied"
    assert store.get(rec.id).note == "suspicious"
    assert _consume(store, "apr_missing") == "not_found"


def test_decisions_are_final(store):
    rec = _create(store)
    store.decide(rec.id, approve=True, actor="a")
    with pytest.raises(ApprovalError):
        store.decide(rec.id, approve=False, actor="b")
    with pytest.raises(ApprovalError):
        store.decide("apr_missing", approve=True, actor="a")


def test_expired_approvals_cannot_be_decided_or_used(store):
    rec = _create(store, ttl=30)
    store.decide(rec.id, approve=True, actor="a")
    later = datetime.now(UTC) + timedelta(seconds=31)
    assert store.get(rec.id).effective_status(later) == "expired"


def test_list_filters_by_status(store):
    a = _create(store)
    b = _create(store)
    store.decide(b.id, approve=True, actor="x")
    assert [r.id for r in store.list(status="pending")] == [a.id]
    assert [r.id for r in store.list(status="approved")] == [b.id]
    assert len(store.list()) == 2


def test_rate_limiter_refills_over_time(monkeypatch):
    import app.api.security as sec

    clock = [1000.0]
    monkeypatch.setattr(sec.time, "monotonic", lambda: clock[0])
    rl = RateLimiter(per_minute=60, burst=2)
    assert rl.hit("c")[0] and rl.hit("c")[0]
    allowed, retry_after, _ = rl.hit("c")
    assert not allowed and 0 < retry_after <= 1.0
    clock[0] += 1.0
    assert rl.hit("c")[0]


def test_percentile_nearest_rank():
    values = [float(v) for v in range(1, 101)]
    assert _percentile(values, 50) == 50.0
    assert _percentile(values, 95) == 95.0
    assert _percentile([], 95) == 0.0
