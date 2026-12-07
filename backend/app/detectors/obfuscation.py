"""Turns normalizer findings into signals, and flags attack patterns that only
became visible after de-obfuscation (strong evidence of evasion intent)."""

from __future__ import annotations

from collections.abc import Sequence

from app.core.types import Signal, ThreatCategory
from app.detectors.base import Segment

# Base weight per technique. Benign text can contain encoded data or emoji;
# invisible characters inside words or Unicode tag smuggling almost never do.
TECHNIQUE_WEIGHTS: dict[str, tuple[float, str]] = {
    "unicode_tags": (0.6, "Hidden text smuggled in Unicode tag characters"),
    "variation_selectors": (0.5, "Data hidden in Unicode variation selectors"),
    "bidi_controls": (0.3, "Bidirectional-override characters reorder displayed text"),
    "homoglyphs": (0.3, "Words mix Latin letters with Greek/Cyrillic look-alikes"),
    "invisible_chars": (0.2, "Zero-width characters inserted inside words"),
    "character_spacing": (0.2, "Letters split apart by spaces or separators"),
    "encoded_payload": (0.15, "Encoded payload (Base64/hex/URL/escapes) decoded to readable text"),
    "unicode_compatibility": (0.15, "Full-width or stylised Unicode letters"),
    "leetspeak": (0.1, "Digits or symbols substituted for letters"),
}

HIDDEN_INSTRUCTION_WEIGHT = 0.5


def detect_obfuscation(segments: Sequence[Segment], pattern_signals: Sequence[Signal]) -> list[Signal]:
    signals: list[Signal] = []
    for seg in segments:
        for finding in seg.views.findings:
            if finding.technique not in TECHNIQUE_WEIGHTS:
                continue
            weight, description = TECHNIQUE_WEIGHTS[finding.technique]
            if finding.technique == "invisible_chars" and finding.count >= 5:
                weight = 0.35
            signals.append(
                Signal(
                    rule_id=f"OBF-{finding.technique.upper().replace('_', '-')}",
                    category=ThreatCategory.OBFUSCATION,
                    weight=weight,
                    description=description,
                    segment_id=seg.id,
                    source=seg.source,
                    view="normalized",
                    evidence=f"{finding.count}x {finding.detail}".strip(),
                )
            )

        hidden = [s for s in pattern_signals if s.segment_id == seg.id and s.obfuscated]
        if hidden:
            views = sorted({s.view for s in hidden})
            rules = sorted({s.rule_id for s in hidden})
            signals.append(
                Signal(
                    rule_id="OBF-HIDDEN-INSTRUCTION",
                    category=ThreatCategory.OBFUSCATION,
                    weight=HIDDEN_INSTRUCTION_WEIGHT,
                    description="Attack pattern only visible after de-obfuscation (evasion attempt)",
                    segment_id=seg.id,
                    source=seg.source,
                    view=",".join(views),
                    evidence=f"rules {', '.join(rules)} matched in {', '.join(views)} view",
                    obfuscated=True,
                )
            )
    return signals
