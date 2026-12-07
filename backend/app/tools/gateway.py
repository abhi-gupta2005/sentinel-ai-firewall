"""Tool-call gateway.

A model can *ask* for a tool call. Whether it runs is decided here, from the
policy and from facts the model cannot change:

1. Hard checks (any failure -> BLOCK): the tool is registered and enabled
   (default deny), the principal holds an allowed role, the arguments match
   the declared schema, and the per-tool rate limit is not exceeded.
2. Content checks: every string argument goes through the input detectors
   (injection, exfiltration, DLP ...) plus argument-specific heuristics
   (path traversal, shell / SQL injection, SSRF). Risk at or above the block
   threshold, or a DLP entity with action=block, -> BLOCK.
3. Approval: high-impact calls go to HUMAN_REVIEW and get a one-time approval
   bound to the exact tool, arguments and principal. Retrying the identical
   call with an approved ``approval_id`` returns ALLOW once.

The gateway never executes anything. A detection result is evidence, never
authorization: the role check and the approval are what authorize a call.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime

from app.core import reporting
from app.core.pipeline import FirewallEngine
from app.core.policy import Policy, PolicyOutcome
from app.core.types import Decision, Severity, Signal, Source, ThreatCategory
from app.detectors.dlp import mask_secrets
from app.tools.approvals import ApprovalRecord, ApprovalStore, args_hash, canonical_args
from app.tools.arg_checks import heuristic_signals, scannable_strings, validate_arguments
from app.tools.models import ApprovalInfo, ToolCallRequest, ToolCallResult, Violation

ARGS_PREVIEW_CHARS = 300

# Weight of the signal recorded for each hard violation (they block regardless).
_VIOLATION_WEIGHT = {
    "GW-UNKNOWN-TOOL": 0.9,
    "GW-TOOL-DISABLED": 0.9,
    "GW-ROLE-DENIED": 0.9,
    "GW-RATE-LIMIT": 0.5,
    "GW-APPROVAL-MISMATCH": 0.9,
}
_DEFAULT_VIOLATION_WEIGHT = 0.7

_RULE_TEXT = {
    "GW-ALLOW": "All gateway checks passed",
    "GW-APPROVED": "Call matches a human approval (one-time use)",
    "GW-DLP-BLOCK": "Arguments contain an entity configured with action=block",
    "GW-RISK-BLOCK": "Argument risk is at or above the block threshold",
    "GW-APPROVAL-REQUIRED": "Tool policy requires human approval",
    "GW-CRITICAL-TOOL": "Critical-risk tools always need human approval",
    "GW-UNTRUSTED-CONTEXT": "Model context held untrusted content; non-low-risk tools need approval",
    "GW-RISK-REVIEW": "Argument risk is at or above the human-review threshold",
    "GW-SENSITIVE-ARGS": "Arguments carry high-severity sensitive data",
    "GW-APPROVAL-PENDING": "Approval exists but has not been decided yet",
    "GW-APPROVAL-DENIED": "A reviewer denied this call",
    "GW-APPROVAL-USED": "Approval was already used",
    "GW-APPROVAL-EXPIRED": "Approval expired",
    "GW-APPROVAL-NOT-FOUND": "Unknown approval id",
}


class _SlidingWindow:
    """Per-(principal, tool) call counter over the last 60 seconds."""

    def __init__(self) -> None:
        self._calls: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: tuple[str, str], now: float) -> deque[float]:
        q = self._calls[key]
        while q and now - q[0] >= 60.0:
            q.popleft()
        return q

    def would_exceed(self, key: tuple[str, str], limit: int) -> bool:
        with self._lock:
            return len(self._trim(key, time.monotonic())) >= limit

    def record(self, key: tuple[str, str]) -> None:
        with self._lock:
            now = time.monotonic()
            self._trim(key, now).append(now)


def _violation_signal(v: Violation) -> Signal:
    return Signal(
        rule_id=v.code,
        category=ThreatCategory.UNAUTHORIZED_TOOL,
        weight=_VIOLATION_WEIGHT.get(v.code, _DEFAULT_VIOLATION_WEIGHT),
        description=v.message,
        segment_id=f"arg:{v.argument}" if v.argument else "tool",
        source=Source.MODEL_OUTPUT,
        view="policy",
        evidence="",
    )


def _outcome(decision: Decision, rule_id: str, text: str | None = None) -> PolicyOutcome:
    return PolicyOutcome(decision, rule_id, text or _RULE_TEXT.get(rule_id, rule_id))


class ToolGateway:
    def __init__(self, engine: FirewallEngine, approvals: ApprovalStore):
        self.engine = engine
        self.approvals = approvals
        self._rate = _SlidingWindow()

    def check(self, req: ToolCallRequest) -> ToolCallResult:
        started = time.perf_counter()
        policy: Policy = self.engine.policy  # one snapshot for the whole check
        cfg = policy.tools
        tool = cfg.registry.get(req.tool_name)
        request_id = reporting.new_request_id("tool")
        a_hash = args_hash(req.tool_name, req.arguments, req.principal.id)
        rate_key = (req.principal.id, req.tool_name)

        # 1. hard checks
        violations: list[Violation] = []
        if tool is None:
            violations.append(Violation(code="GW-UNKNOWN-TOOL", message="tool is not registered (default deny)"))
        elif not tool.enabled:
            violations.append(Violation(code="GW-TOOL-DISABLED", message="tool is disabled by policy"))
        else:
            if not set(req.principal.roles) & set(tool.allowed_roles):
                violations.append(
                    Violation(code="GW-ROLE-DENIED", message="principal has none of the roles allowed for this tool")
                )
            violations.extend(validate_arguments(tool, req.arguments))
            if tool.max_calls_per_minute and self._rate.would_exceed(rate_key, tool.max_calls_per_minute):
                violations.append(
                    Violation(code="GW-RATE-LIMIT", message=f"more than {tool.max_calls_per_minute} calls per minute")
                )

        # 2. content checks
        strings = scannable_strings(tool, req.arguments)
        analysis = self.engine.analyze_texts([(seg, Source.MODEL_OUTPUT, text) for seg, text in strings])
        signals = [*analysis.signals, *heuristic_signals(strings), *(_violation_signal(v) for v in violations)]
        assessment = self.engine.risk.assess(signals)
        findings = analysis.findings
        thresholds = policy.thresholds

        approval: ApprovalRecord | None = None
        if violations:
            outcome = _outcome(Decision.BLOCK, violations[0].code, violations[0].message)
        elif any(f.action == "block" for f in findings):
            outcome = _outcome(Decision.BLOCK, "GW-DLP-BLOCK")
        elif assessment.risk >= thresholds.block:
            outcome = _outcome(Decision.BLOCK, "GW-RISK-BLOCK")
        else:
            assert tool is not None
            needs: list[str] = []
            if tool.requires_approval:
                needs.append("GW-APPROVAL-REQUIRED")
            if tool.risk == "critical":
                needs.append("GW-CRITICAL-TOOL")
            if req.untrusted_context and cfg.untrusted_context_requires_approval and tool.risk != "low":
                needs.append("GW-UNTRUSTED-CONTEXT")
            if assessment.risk >= thresholds.human_review:
                needs.append("GW-RISK-REVIEW")
            if any(f.action != "log" and f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings):
                needs.append("GW-SENSITIVE-ARGS")

            if not needs:
                outcome = _outcome(Decision.ALLOW, "GW-ALLOW")
            elif req.approval_id:
                outcome, approval = self._use_approval(req, a_hash, violations)
            else:
                approval = self.approvals.create(
                    tool_name=req.tool_name,
                    args_hash=a_hash,
                    principal_id=req.principal.id,
                    request_id=request_id,
                    reasons=needs,
                    args_preview=mask_secrets(canonical_args(req.arguments))[:ARGS_PREVIEW_CHARS],
                    ttl_seconds=cfg.approval_ttl_seconds,
                )
                outcome = _outcome(Decision.HUMAN_REVIEW, needs[0])

        if outcome.decision is Decision.ALLOW and tool is not None and tool.max_calls_per_minute:
            self._rate.record(rate_key)

        now = datetime.now(UTC)
        return ToolCallResult(
            request_id=request_id,
            timestamp=now,
            decision=outcome.decision,
            risk_score=round(assessment.risk * 100, 1),
            risk_level=assessment.level,
            threats=reporting.threats(assessment, findings),
            reasons=reporting.reasons(assessment),
            applied_policy=reporting.applied_policy(policy, outcome),
            dlp_findings=reporting.dlp_out(findings),
            tool_name=req.tool_name,
            tool_risk=tool.risk if tool else None,
            violations=violations,
            approval=(
                ApprovalInfo(
                    approval_id=approval.id,
                    status=approval.effective_status(now),
                    expires_at=approval.expires_at,
                    reasons=approval.reasons,
                )
                if approval
                else None
            ),
            args_fingerprint=a_hash[:16],
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )

    def _use_approval(
        self, req: ToolCallRequest, a_hash: str, violations: list[Violation]
    ) -> tuple[PolicyOutcome, ApprovalRecord | None]:
        assert req.approval_id is not None
        result, record = self.approvals.consume(
            req.approval_id, tool_name=req.tool_name, args_hash=a_hash, principal_id=req.principal.id
        )
        if result == "ok":
            return _outcome(Decision.ALLOW, "GW-APPROVED"), record
        if result == "pending":
            return _outcome(Decision.HUMAN_REVIEW, "GW-APPROVAL-PENDING"), record
        if result == "mismatch":
            v = Violation(
                code="GW-APPROVAL-MISMATCH",
                message="approval was granted for a different tool, arguments or principal",
            )
            violations.append(v)
            return _outcome(Decision.BLOCK, v.code, v.message), None
        rule = {
            "denied": "GW-APPROVAL-DENIED",
            "used": "GW-APPROVAL-USED",
            "expired": "GW-APPROVAL-EXPIRED",
            "not_found": "GW-APPROVAL-NOT-FOUND",
        }[result]
        return _outcome(Decision.BLOCK, rule), record if result != "not_found" else None
