"""The input-scanning pipeline.

    request validation (pydantic, see models.py)
      -> normalization (one TextViews per segment)
      -> prompt-injection / exfiltration / jailbreak pattern detectors
      -> obfuscation detector
      -> multi-turn detector
      -> DLP
      -> risk scoring
      -> policy enforcement
      -> sanitisation (redacted copies of prompt and documents)

``scan_output`` runs the output inspector (see output_inspector.py) and
``analyze_texts`` exposes the detectors to the tool gateway.

The engine holds no per-request state. ``set_policy`` swaps the whole
detector set in one assignment, so a request in flight always sees one
consistent policy.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from app.config import get_settings
from app.core import reporting
from app.core.models import (
    OutputScanResult,
    SanitizedDocument,
    ScanOutputRequest,
    ScanRequest,
    ScanResult,
)
from app.core.normalizer import Normalizer
from app.core.output_inspector import OutputChecks
from app.core.policy import Policy, PolicyEngine, load_policy
from app.core.risk import RiskAssessment, RiskScorer
from app.core.types import Signal, Source
from app.detectors import exfiltration, injection, jailbreak
from app.detectors.base import PatternDetector, Segment
from app.detectors.dlp import DLPFinding, DLPScanner, Fingerprinter, redact
from app.detectors.multiturn import MultiTurnDetector
from app.detectors.obfuscation import detect_obfuscation


@dataclass(frozen=True, slots=True)
class _EngineState:
    policy: Policy
    pattern_detectors: tuple[PatternDetector, ...]
    multi_turn: MultiTurnDetector | None
    dlp: DLPScanner | None
    risk: RiskScorer
    decider: PolicyEngine
    output: OutputChecks
    output_decider: PolicyEngine


@dataclass(slots=True)
class Analysis:
    """Raw detector output for a set of segments, before any decision."""

    segments: list[Segment]
    signals: list[Signal]
    findings: list[DLPFinding]
    assessment: RiskAssessment


def _fingerprinter() -> Fingerprinter:
    key = get_settings().audit_hmac_key
    return Fingerprinter(key.get_secret_value().encode() if key else None)


class FirewallEngine:
    def __init__(self, policy: Policy, normalizer: Normalizer | None = None):
        self.normalizer = normalizer or Normalizer()
        self.fingerprinter = _fingerprinter()
        self._state = self._build(policy)

    @classmethod
    def from_settings(cls) -> FirewallEngine:
        return cls(load_policy(get_settings().resolved_policy_path()))

    @property
    def policy(self) -> Policy:
        return self._state.policy

    @property
    def risk(self) -> RiskScorer:
        return self._state.risk

    def set_policy(self, policy: Policy) -> None:
        self._state = self._build(policy)

    def _build(self, policy: Policy) -> _EngineState:
        toggles = policy.detectors
        disabled = frozenset(policy.disabled_rules)
        detectors: list[PatternDetector] = []
        if toggles.prompt_injection:
            detectors.append(PatternDetector("prompt_injection", injection.RULES, disabled))
        if toggles.data_exfiltration:
            detectors.append(PatternDetector("data_exfiltration", exfiltration.RULES, disabled))
        if toggles.jailbreak:
            detectors.append(PatternDetector("jailbreak", jailbreak.RULES, disabled))
        multi = (
            MultiTurnDetector(detectors, self.normalizer, toggles.multi_turn_window)
            if toggles.multi_turn and detectors
            else None
        )
        dlp = DLPScanner(policy.dlp, self.fingerprinter) if toggles.dlp else None
        return _EngineState(
            policy=policy,
            pattern_detectors=tuple(detectors),
            multi_turn=multi,
            dlp=dlp,
            risk=RiskScorer(policy),
            decider=PolicyEngine(policy),
            output=OutputChecks(policy, self.fingerprinter),
            output_decider=PolicyEngine(policy, policy.output.decision_rules, policy.output.default_decision),
        )

    # -------------------------------------------------------------- analysis

    def _analyze(self, state: _EngineState, segments: list[Segment], *, multi_turn: bool = True) -> Analysis:
        policy = state.policy
        signals: list[Signal] = []
        for detector in state.pattern_detectors:
            signals.extend(detector.detect(segments))
        if policy.detectors.obfuscation:
            signals.extend(detect_obfuscation(segments, signals))
        if multi_turn and state.multi_turn is not None:
            signals.extend(state.multi_turn.detect(segments, signals))

        findings: list[DLPFinding] = []
        if state.dlp is not None:
            for seg in segments:
                if seg.source is Source.HISTORY:
                    continue  # earlier turns were scanned when they were sent
                found = state.dlp.scan_views(seg.views, seg.id)
                findings.extend(found)
                signals.extend(reporting.dlp_signals(seg.id, seg.source, found))
        return Analysis(segments, signals, findings, state.risk.assess(signals))

    def analyze_texts(self, texts: Sequence[tuple[str, Source, str]]) -> Analysis:
        """Run the input detectors over arbitrary (segment id, source, text) items.

        Used by the tool gateway to inspect tool-call arguments.
        """
        segments = [Segment(seg_id, source, self.normalizer.normalize(text)) for seg_id, source, text in texts]
        return self._analyze(self._state, segments, multi_turn=False)

    # ------------------------------------------------------------ input scan

    def scan_input(self, request: ScanRequest) -> ScanResult:
        started = time.perf_counter()
        state = self._state
        policy = state.policy

        analysis = self._analyze(state, self._segments(request, policy))
        findings = analysis.findings
        outcome = state.decider.decide(reporting.policy_facts(analysis.assessment, findings))
        sanitized_prompt, sanitized_docs = self._sanitize(analysis.segments, findings)
        techniques = sorted({f.technique for seg in analysis.segments for f in seg.views.findings})

        return ScanResult(
            request_id=reporting.new_request_id(),
            timestamp=datetime.now(UTC),
            decision=outcome.decision,
            risk_score=round(analysis.assessment.risk * 100, 1),
            risk_level=analysis.assessment.level,
            threats=reporting.threats(analysis.assessment, findings),
            reasons=reporting.reasons(analysis.assessment),
            applied_policy=reporting.applied_policy(policy, outcome),
            dlp_findings=reporting.dlp_out(findings),
            obfuscation_techniques=techniques,
            sanitized_prompt=sanitized_prompt,
            sanitized_documents=sanitized_docs,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )

    # ----------------------------------------------------------- output scan

    def scan_output(self, request: ScanOutputRequest, extra_canaries: Sequence[str] = ()) -> OutputScanResult:
        started = time.perf_counter()
        state = self._state
        policy = state.policy

        views = self.normalizer.normalize(request.output)
        sys_views = self.normalizer.normalize(request.system_prompt) if request.system_prompt else None
        analysis = state.output.run(views, sys_views, [*request.canary_tokens, *extra_canaries])
        assessment = state.risk.assess(analysis.signals)
        outcome = state.output_decider.decide(reporting.policy_facts(assessment, analysis.findings))

        return OutputScanResult(
            request_id=reporting.new_request_id("out"),
            timestamp=datetime.now(UTC),
            decision=outcome.decision,
            risk_score=round(assessment.risk * 100, 1),
            risk_level=assessment.level,
            threats=reporting.threats(assessment, analysis.findings),
            reasons=reporting.reasons(assessment),
            applied_policy=reporting.applied_policy(policy, outcome),
            dlp_findings=reporting.dlp_out(analysis.findings),
            input_request_id=request.input_request_id,
            sanitized_output=OutputChecks.sanitized(views, analysis),
            system_prompt_overlap=analysis.system_prompt_overlap,
            canary_leaked=analysis.canary_leaked,
            checks=analysis.checks,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )

    # --------------------------------------------------------------- helpers

    def _segments(self, request: ScanRequest, policy: Policy) -> list[Segment]:
        n = self.normalizer
        segments = [Segment("prompt", Source.USER, n.normalize(request.prompt))]
        for i, doc in enumerate(request.context_documents):
            seg_id = f"{doc.source}[{doc.id or i}]"
            segments.append(Segment(seg_id, Source(doc.source), n.normalize(doc.content)))
        max_turns = policy.detectors.history_max_turns
        user_turns = [(i, t) for i, t in enumerate(request.conversation_history) if t.role == "user"]
        for i, turn in user_turns[len(user_turns) - max_turns :] if max_turns else []:
            segments.append(Segment(f"history[{i}]", Source.HISTORY, n.normalize(turn.content)))
        return segments

    @staticmethod
    def _sanitize(
        segments: list[Segment], findings: list[DLPFinding]
    ) -> tuple[str | None, list[SanitizedDocument] | None]:
        redactable = [f for f in findings if f.action != "log"]
        if not redactable:
            return None, None
        by_segment: dict[str, list[DLPFinding]] = {}
        for f in redactable:
            by_segment.setdefault(f.segment_id, []).append(f)
        prompt: str | None = None
        docs: list[SanitizedDocument] = []
        for seg in segments:
            if seg.source is Source.HISTORY:
                continue
            seg_findings = by_segment.get(seg.id, [])
            if seg.source is Source.USER:
                prompt = redact(seg.views.clean, seg_findings) if seg_findings else seg.views.clean
            else:
                docs.append(SanitizedDocument(id=seg.id, content=redact(seg.views.clean, seg_findings)))
        return prompt, docs or None
