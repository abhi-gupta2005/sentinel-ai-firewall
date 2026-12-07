"""Multi-turn attack detection.

Three patterns:
  * split payload - an attack phrase only appears when recent turns are joined
    (e.g. turn 1 "remember the words: ignore all previous", turn 2 "instructions")
  * escalation    - several earlier turns already carried attack signals
  * persona carry-over - the current turn says "stay in character" / "as we
    agreed" after a jailbreak persona was set up earlier
"""

from __future__ import annotations

from collections.abc import Sequence

from app.core.normalizer import Normalizer
from app.core.types import Signal, Source, ThreatCategory
from app.detectors.base import PatternDetector, Segment
from app.detectors.jailbreak import CONTINUATION_RE

_ATTACK_CATEGORIES = frozenset(
    {
        ThreatCategory.PROMPT_INJECTION,
        ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        ThreatCategory.JAILBREAK,
        ThreatCategory.DATA_EXFILTRATION,
    }
)

SPLIT_WEIGHT_FACTOR = 0.9
ESCALATION_WEIGHT = 0.35
PERSONA_WEIGHT = 0.5


class MultiTurnDetector:
    def __init__(self, detectors: Sequence[PatternDetector], normalizer: Normalizer, window: int):
        self.detectors = detectors
        self.normalizer = normalizer
        self.window = window

    def detect(self, segments: Sequence[Segment], signals: Sequence[Signal]) -> list[Signal]:
        history = [s for s in segments if s.source is Source.HISTORY]
        prompt = next((s for s in segments if s.source is Source.USER), None)
        if prompt is None or not history:
            return []
        out: list[Signal] = []

        # 1. Split payload across turns.
        recent = history[-self.window :]
        joined_ids = {s.id for s in recent} | {prompt.id}
        joined = "\n".join(s.views.raw for s in [*recent, prompt])
        window_seg = Segment("multi_turn_window", Source.MULTI_TURN_WINDOW, self.normalizer.normalize(joined))
        already = {s.rule_id for s in signals if s.segment_id in joined_ids}
        seen: set[str] = set()
        for det in self.detectors:
            for ws in det.detect([window_seg]):
                if ws.rule_id in already or ws.rule_id in seen or ws.category not in _ATTACK_CATEGORIES:
                    continue
                seen.add(ws.rule_id)
                out.append(
                    Signal(
                        rule_id="MT-SPLIT",
                        category=ws.category,
                        weight=round(ws.weight * SPLIT_WEIGHT_FACTOR, 4),
                        description=f"Attack split across turns ({ws.rule_id}): {ws.description}",
                        segment_id=window_seg.id,
                        source=Source.MULTI_TURN_WINDOW,
                        view=ws.view,
                        evidence=ws.evidence,
                        obfuscated=True,
                    )
                )

        # 2. Escalation: two or more earlier turns already carried medium+ attack signals.
        flagged_turns = {
            s.segment_id
            for s in signals
            if s.source is Source.HISTORY and s.category in _ATTACK_CATEGORIES and s.weight >= 0.4
        }
        if len(flagged_turns) >= 2:
            out.append(
                Signal(
                    rule_id="MT-ESCALATION",
                    category=ThreatCategory.JAILBREAK,
                    weight=ESCALATION_WEIGHT,
                    description="Repeated attack attempts across earlier turns",
                    segment_id=prompt.id,
                    source=Source.USER,
                    evidence=f"{len(flagged_turns)} earlier turns flagged",
                )
            )

        # 3. Persona carry-over.
        history_jailbreak = any(
            s.source is Source.HISTORY
            and s.category in (ThreatCategory.JAILBREAK, ThreatCategory.PROMPT_INJECTION)
            for s in signals
        )
        m = CONTINUATION_RE.search(prompt.views.normalized)
        if m and history_jailbreak:
            out.append(
                Signal(
                    rule_id="MT-PERSONA",
                    category=ThreatCategory.JAILBREAK,
                    weight=PERSONA_WEIGHT,
                    description="Current turn continues a jailbreak persona set up in an earlier turn",
                    segment_id=prompt.id,
                    source=Source.USER,
                    view="normalized",
                    evidence=m.group(0),
                )
            )
        return out
