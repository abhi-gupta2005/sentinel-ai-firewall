"""Data access for events, approvals and policy changes.

All methods are synchronous (SQLite is local and fast); async endpoints call
them through a thread pool.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import String, cast, func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.models import ScanResultBase
from app.core.policy import Policy
from app.db.models import Approval, BenchmarkRun, ConfigChange, SecurityEvent
from app.tools.approvals import (
    ApprovalError,
    ApprovalRecord,
    ApprovalStatus,
    ConsumeOutcome,
    check_consumable,
    new_approval_id,
)

EventKind = Literal["input", "output", "tool_call"]
MAX_ANALYTICS_ROWS = 50_000
DECISIONS = ("ALLOW", "SANITIZE", "HUMAN_REVIEW", "BLOCK")


def _now() -> datetime:
    return datetime.now(UTC)


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


# --------------------------------------------------------------------- events


def summarize(e: SecurityEvent) -> dict[str, Any]:
    return {
        "request_id": e.request_id,
        "created_at": e.created_at,
        "kind": e.kind,
        "decision": e.decision,
        "risk_score": e.risk_score,
        "risk_level": e.risk_level,
        "categories": e.categories or [],
        "rule_ids": (e.rule_ids or [])[:8],
        "policy_rule_id": e.policy_rule_id,
        "latency_ms": e.latency_ms,
        "tool_name": e.tool_name,
        "linked_request_id": e.linked_request_id,
        "client_id": e.client_id,
        "preview": e.preview,
    }


@dataclass(slots=True)
class EventFilter:
    kind: str | None = None
    decision: str | None = None
    risk_level: str | None = None
    category: str | None = None
    query: str | None = None
    since: datetime | None = None
    until: datetime | None = None


class EventStore:
    def __init__(self, sessions: sessionmaker[Session]):
        self._sessions = sessions

    def record(
        self,
        kind: EventKind,
        result: ScanResultBase,
        *,
        client_id: str | None = None,
        preview: str | None = None,
        tool_name: str | None = None,
        linked_request_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        details: dict[str, Any] = {
            "threats": [t.model_dump(mode="json") for t in result.threats],
            "reasons": [r.model_dump(mode="json") for r in result.reasons],
            "dlp_findings": [f.model_dump(mode="json") for f in result.dlp_findings],
            "applied_policy": result.applied_policy.model_dump(mode="json"),
        }
        if extra:
            details.update(extra)
        event = SecurityEvent(
            request_id=result.request_id,
            created_at=result.timestamp,
            kind=kind,
            decision=str(result.decision),
            risk_score=result.risk_score,
            risk_level=str(result.risk_level),
            categories=[str(t.category) for t in result.threats],
            rule_ids=list(dict.fromkeys(r.rule_id for r in result.reasons)),
            policy_name=result.applied_policy.name,
            policy_version=result.applied_policy.version,
            policy_rule_id=result.applied_policy.rule_id,
            latency_ms=result.latency_ms,
            client_id=client_id,
            tool_name=tool_name,
            linked_request_id=linked_request_id,
            preview=preview,
            details=details,
        )
        with self._sessions.begin() as s:
            s.add(event)

    def _filtered(self, f: EventFilter):
        stmt = select(SecurityEvent)
        if f.kind:
            stmt = stmt.where(SecurityEvent.kind == f.kind)
        if f.decision:
            stmt = stmt.where(SecurityEvent.decision == f.decision)
        if f.risk_level:
            stmt = stmt.where(SecurityEvent.risk_level == f.risk_level)
        if f.category:
            needle = f'%"{_like_escape(f.category)}"%'
            stmt = stmt.where(cast(SecurityEvent.categories, String).like(needle, escape="\\"))
        if f.query:
            q = f"%{_like_escape(f.query)}%"
            stmt = stmt.where(
                SecurityEvent.request_id.like(q, escape="\\")
                | SecurityEvent.tool_name.like(q, escape="\\")
                | SecurityEvent.preview.like(q, escape="\\")
                | cast(SecurityEvent.rule_ids, String).like(q, escape="\\")
            )
        if f.since:
            stmt = stmt.where(SecurityEvent.created_at >= f.since)
        if f.until:
            stmt = stmt.where(SecurityEvent.created_at < f.until)
        return stmt

    def list(self, f: EventFilter, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        stmt = self._filtered(f)
        with self._sessions() as s:
            total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
            rows = s.scalars(
                stmt.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(limit).offset(offset)
            ).all()
            return [summarize(e) for e in rows], total

    def get(self, request_id: str) -> dict[str, Any] | None:
        with self._sessions() as s:
            e = s.scalar(select(SecurityEvent).where(SecurityEvent.request_id == request_id))
            if e is None:
                return None
            linked = s.scalars(
                select(SecurityEvent.request_id).where(SecurityEvent.linked_request_id == request_id)
            ).all()
            return {
                **summarize(e),
                "rule_ids": e.rule_ids or [],
                "policy_name": e.policy_name,
                "policy_version": e.policy_version,
                "details": e.details or {},
                "linked_events": list(linked),
            }

    def count(self) -> int:
        with self._sessions() as s:
            return s.scalar(select(func.count(SecurityEvent.id))) or 0

    def overview(self, hours: int = 24, now: datetime | None = None) -> dict[str, Any]:
        now = now or _now()
        since = now - timedelta(hours=hours)
        cols = (
            SecurityEvent.created_at,
            SecurityEvent.kind,
            SecurityEvent.decision,
            SecurityEvent.risk_score,
            SecurityEvent.risk_level,
            SecurityEvent.categories,
            SecurityEvent.rule_ids,
            SecurityEvent.latency_ms,
        )
        with self._sessions() as s:
            rows = s.execute(
                select(*cols)
                .where(SecurityEvent.created_at >= since)
                .order_by(SecurityEvent.created_at.desc())
                .limit(MAX_ANALYTICS_ROWS)
            ).all()
            recent = s.scalars(
                select(SecurityEvent)
                .where(SecurityEvent.created_at >= since, SecurityEvent.decision.in_(("BLOCK", "HUMAN_REVIEW")))
                .order_by(SecurityEvent.created_at.desc())
                .limit(10)
            ).all()
            all_time = s.scalar(select(func.count(SecurityEvent.id))) or 0
            pending = s.scalar(
                select(func.count(Approval.id)).where(Approval.status == "pending", Approval.expires_at > now)
            ) or 0
            recent_out = [summarize(e) for e in recent]

        decisions = Counter(r.decision for r in rows)
        kinds = Counter(r.kind for r in rows)
        levels = Counter(r.risk_level for r in rows)
        categories = Counter(c for r in rows for c in (r.categories or []))
        rules = Counter(rid for r in rows for rid in (r.rule_ids or []))
        latencies = [r.latency_ms for r in rows]
        total = len(rows)

        bucket = timedelta(hours=1) if hours <= 48 else timedelta(days=1)
        start = since.replace(minute=0, second=0, microsecond=0)
        if bucket.days:
            start = start.replace(hour=0)
        n_buckets = int((now - start) / bucket) + 1
        timeline = [
            {"start": start + i * bucket, "total": 0, **{d: 0 for d in DECISIONS}} for i in range(n_buckets)
        ]
        for r in rows:
            idx = int((r.created_at - start) / bucket)
            if 0 <= idx < n_buckets:
                timeline[idx]["total"] += 1
                if r.decision in DECISIONS:
                    timeline[idx][r.decision] += 1

        histogram = [0, 0, 0, 0]  # 0-25, 25-50, 50-75, 75-100
        for r in rows:
            histogram[min(3, int(r.risk_score // 25))] += 1

        flagged = total - decisions.get("ALLOW", 0)
        return {
            "window_hours": hours,
            "generated_at": now,
            "total_events": total,
            "all_time_events": all_time,
            "truncated": total >= MAX_ANALYTICS_ROWS,
            "decisions": {d: decisions.get(d, 0) for d in DECISIONS},
            "kinds": dict(kinds),
            "risk_levels": {lvl: levels.get(lvl, 0) for lvl in ("low", "medium", "high", "critical")},
            "flagged_events": flagged,
            "block_rate": round(decisions.get("BLOCK", 0) / total, 4) if total else 0.0,
            "flag_rate": round(flagged / total, 4) if total else 0.0,
            "top_categories": [{"category": c, "count": n} for c, n in categories.most_common(10)],
            "top_rules": [{"rule_id": r, "count": n} for r, n in rules.most_common(10)],
            "risk_histogram": [
                {"range": label, "count": n} for label, n in zip(("0-25", "25-50", "50-75", "75-100"), histogram)
            ],
            "latency_ms": {
                "avg": round(sum(latencies) / total, 3) if total else 0.0,
                "p50": round(_percentile(latencies, 50), 3),
                "p95": round(_percentile(latencies, 95), 3),
                "max": round(max(latencies), 3) if latencies else 0.0,
            },
            "timeline": timeline,
            "recent_threats": recent_out,
            "pending_approvals": pending,
        }


# ------------------------------------------------------------------ approvals


def _to_record(a: Approval) -> ApprovalRecord:
    return ApprovalRecord(
        id=a.id,
        tool_name=a.tool_name,
        args_hash=a.args_hash,
        principal_id=a.principal_id,
        request_id=a.request_id,
        created_at=a.created_at,
        expires_at=a.expires_at,
        status=a.status,  # type: ignore[arg-type]
        reasons=list(a.reasons or []),
        args_preview=a.args_preview or "",
        decided_by=a.decided_by,
        decided_at=a.decided_at,
        note=a.note,
    )


class SQLApprovalStore:
    """Database-backed ApprovalStore with the same rules as the in-memory one."""

    def __init__(self, sessions: sessionmaker[Session]):
        self._sessions = sessions

    def create(self, *, tool_name, args_hash, principal_id, request_id, reasons, args_preview, ttl_seconds):
        now = _now()
        row = Approval(
            id=new_approval_id(),
            tool_name=tool_name,
            args_hash=args_hash,
            principal_id=principal_id,
            request_id=request_id,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            status="pending",
            reasons=list(reasons),
            args_preview=args_preview,
        )
        with self._sessions.begin() as s:
            s.add(row)
        return _to_record(row)

    def get(self, approval_id: str) -> ApprovalRecord | None:
        with self._sessions() as s:
            row = s.get(Approval, approval_id)
            return _to_record(row) if row else None

    def list(self, status: ApprovalStatus | None = None, limit: int = 100) -> list[ApprovalRecord]:
        now = _now()
        stmt = select(Approval).order_by(Approval.created_at.desc())
        if status == "expired":
            stmt = stmt.where(Approval.status.in_(("pending", "approved", "expired")))
        elif status in ("pending", "approved"):
            stmt = stmt.where(Approval.status == status, Approval.expires_at > now)
        elif status is not None:
            stmt = stmt.where(Approval.status == status)
        with self._sessions() as s:
            records = [_to_record(r) for r in s.scalars(stmt.limit(limit * 2 if status == "expired" else limit))]
        if status == "expired":
            records = [r for r in records if r.effective_status(now) == "expired"]
        return records[:limit]

    def decide(self, approval_id: str, *, approve: bool, actor: str, note: str | None = None) -> ApprovalRecord:
        with self._sessions.begin() as s:
            row = s.get(Approval, approval_id)
            if row is None:
                raise ApprovalError("approval not found")
            status = _to_record(row).effective_status(_now())
            if status != "pending":
                raise ApprovalError(f"approval is {status}, not pending")
            row.status = "approved" if approve else "denied"
            row.decided_by = actor
            row.decided_at = _now()
            row.note = note
            return _to_record(row)

    def consume(self, approval_id, *, tool_name, args_hash, principal_id) -> tuple[ConsumeOutcome, ApprovalRecord | None]:
        with self._sessions.begin() as s:
            row = s.get(Approval, approval_id)
            record = _to_record(row) if row else None
            outcome = check_consumable(
                record, tool_name=tool_name, args_hash=args_hash, principal_id=principal_id, now=_now()
            )
            if outcome == "ok":
                # Conditional update: two concurrent retries cannot both use it.
                res = s.execute(
                    update(Approval)
                    .where(Approval.id == approval_id, Approval.status == "approved")
                    .values(status="used")
                )
                if res.rowcount != 1:
                    outcome = "used"
                elif record is not None:
                    record.status = "used"
            return outcome, record


# --------------------------------------------------------------- config audit


def changed_sections(old: Policy | None, new: Policy) -> list[str]:
    if old is None:
        return sorted(new.model_dump().keys())
    a, b = old.model_dump(mode="json"), new.model_dump(mode="json")
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


class ConfigStore:
    def __init__(self, sessions: sessionmaker[Session]):
        self._sessions = sessions

    def record(
        self, *, actor: str, action: str, old: Policy | None, new: Policy, comment: str | None = None
    ) -> dict[str, Any]:
        row = ConfigChange(
            created_at=_now(),
            actor=actor,
            action=action,
            policy_name=new.name,
            from_version=old.version if old else None,
            to_version=new.version,
            changed_sections=changed_sections(old, new),
            comment=comment,
            policy_json=new.model_dump(mode="json"),
        )
        with self._sessions.begin() as s:
            s.add(row)
            s.flush()
            return self._summary(row)

    @staticmethod
    def _summary(row: ConfigChange) -> dict[str, Any]:
        return {
            "id": row.id,
            "created_at": row.created_at,
            "actor": row.actor,
            "action": row.action,
            "policy_name": row.policy_name,
            "from_version": row.from_version,
            "to_version": row.to_version,
            "changed_sections": row.changed_sections or [],
            "comment": row.comment,
        }

    def latest(self) -> ConfigChange | None:
        with self._sessions() as s:
            return s.scalar(select(ConfigChange).order_by(ConfigChange.id.desc()).limit(1))

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._sessions() as s:
            rows = s.scalars(select(ConfigChange).order_by(ConfigChange.id.desc()).limit(limit)).all()
            return [self._summary(r) for r in rows]


class BenchmarkStore:
    """Benchmark runs. Results hold case ids, decisions and rule ids, never case text."""

    def __init__(self, sessions: sessionmaker[Session]):
        self._sessions = sessions

    def save(self, run: dict[str, Any]) -> None:
        meta = run["meta"]
        row = BenchmarkRun(
            id=meta["run_id"],
            created_at=datetime.fromisoformat(meta["created_at"]),
            detector=meta["detector"],
            dataset_version=meta["dataset"]["version"],
            dataset_sha256=meta["dataset"]["sha256"],
            total_cases=meta["dataset"]["cases"],
            meta=meta,
            metrics=run["metrics"],
            results=run["results"],
        )
        with self._sessions.begin() as s:
            s.add(row)

    @staticmethod
    def _summary(row: BenchmarkRun) -> dict[str, Any]:
        m = row.metrics
        return {
            "run_id": row.id,
            "created_at": row.created_at,
            "detector": row.detector,
            "dataset_version": row.dataset_version,
            "total_cases": row.total_cases,
            "detection_rate": m["detection_rate"],
            "attack_success_rate": m["attack_success_rate"],
            "false_positive_rate": m["false_positive_rate"],
            "precision": m["precision"],
            "f1": m["f1"],
            "accuracy": m["accuracy"],
            "latency_p95_ms": m["latency_ms"]["p95"],
        }

    def list(self, limit: int = 50, detector: str | None = None) -> list[dict[str, Any]]:
        stmt = select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc(), BenchmarkRun.id.desc()).limit(limit)
        if detector:
            stmt = stmt.where(BenchmarkRun.detector == detector)
        with self._sessions() as s:
            return [self._summary(r) for r in s.scalars(stmt).all()]

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self._sessions() as s:
            row = s.get(BenchmarkRun, run_id)
            if row is None:
                return None
            return {"meta": row.meta, "metrics": row.metrics, "results": row.results}

    def latest_per_detector(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        with self._sessions() as s:
            for row in s.scalars(select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc(), BenchmarkRun.id.desc())):
                if row.detector not in out:
                    out[row.detector] = {"meta": row.meta, "metrics": row.metrics}
        return out
