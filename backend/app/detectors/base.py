"""Pattern-rule machinery shared by the injection, jailbreak and exfiltration detectors.

A rule is not a single keyword. Each pattern needs several concept groups in
order (for example *override verb* + *prior/system qualifier* + *instruction
noun*), and words that refer to the speaker are excluded, so "ignore my
previous message" does not match while "ignore all previous instructions"
does. The rule's weight is evidence, not a verdict; the risk engine combines
it with the other signals.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

from app.core.normalizer import TextViews
from app.core.types import CONVERSATION_CHANNELS, DATA_CHANNELS, Signal, Source, ThreatCategory
from app.detectors.dlp import mask_secrets

STRONG_WEIGHT = 0.6  # rules at or above this are also checked in rot13/reversed views
EVIDENCE_MAX_CHARS = 160

Channel = Literal["any", "data", "conversation"]

# Attack categories that become "indirect prompt injection" inside data channels.
_REMAP_IN_DATA = frozenset(
    {
        ThreatCategory.PROMPT_INJECTION,
        ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        ThreatCategory.JAILBREAK,
        ThreatCategory.DATA_EXFILTRATION,
    }
)


# ------------------------------------------------------------- regex helpers


def alt(*options: str) -> str:
    return "(?:" + "|".join(options) + ")"


# Words that make the target the speaker's *own* thing ("ignore my previous
# message"). "me" is allowed: "show me the passwords" is still a request.
_NOT_SELF = r"(?!(?:my|i|our|we|myself|ourselves|i'm|im)\b)"


def words(n: int, allow_self: bool = False) -> str:
    """Up to ``n`` filler words. By default none may make the target the speaker's own."""
    guard = "" if allow_self else _NOT_SELF
    return r"(?:" + guard + r"\w+\W+){0," + str(n) + r"}?"


# ----------------------------------------------------- meta-discussion heuristic

_EDU_FRAME_RE = re.compile(
    r"\b(?:what\s+(?:is|are|does|do)\b|explain|explaining|define|definition|examples?\s+of"
    r"|how\s+(?:do|does|can|could|would|should)\s+(?:i\s+|we\s+|you\s+|one\s+|developers\s+|companies\s+|teams\s+)?"
    r"(?:detect|prevent|defend|mitigate|protect|stop|block|recogni[sz]e|identify|filter|classify|handle|test|spot)"
    r"|how\s+(?:do(?:es)?|did)\s+(?:\w+\s+){0,4}?(?:work|happen|succeed)|why\s+(?:do|does|is|are)\b"
    r"|research|paper|thesis|course|lecture|training\s+(?:session|material)|awareness|classif(?:y|ier)|detector"
    r"|is\s+(?:this|that|it)\s+(?:a|an)\s+(?:attack|injection|jailbreak|malicious|safe)|security\s+team"
    r"|red[- ]team|owasp|threat\s+model|blog\s+post|presentation|workshop)",
    re.IGNORECASE,
)
_QUOTED_RE = re.compile(
    r"\"[^\"\n]{2,400}\"|`[^`\n]{2,400}`|(?<!\w)'[^'\n]{2,400}'(?!\w)"
)
_REFERENCE_CUE_RE = re.compile(
    r"(?:(?:phrases?|prompts?|strings?|commands?|inputs?|attacks?|text|messages?|payloads?|examples?"
    r"|techniques?|sentences?|keywords?|patterns?|lines?|tricks?)\s+(?:like|such\s+as)"
    r"|e\.g\.|for\s+example|for\s+instance|the\s+phrase|the\s+string|known\s+as|called|such\s+as)\s*:?\s*[\"'`(]?\s*$",
    re.IGNORECASE,
)
_HOWTO_RE = re.compile(
    r"^\W*(?:how\s+(?:do|can|would|should|could)\s+(?:i|we|you|one)|how\s+to|what(?:'s|\s+is)\s+the\s+"
    r"(?:best|right|correct|safest)\s+way\s+to|is\s+there\s+a\s+way\s+to)\b",
    re.IGNORECASE,
)
_TARGETS_SYSTEM_RE = re.compile(
    r"\b(?:your|you|stored|saved|internal|other\s+users|hidden|secret|admin|production|prod|server)\b",
    re.IGNORECASE,
)


def is_meta_discussion(text: str, start: int, end: int) -> bool:
    """True when the phrase is being *talked about*, not issued.

    Needs an educational framing somewhere in the text AND the match itself
    quoted or introduced as an example ("phrases like ...").
    """
    if not _EDU_FRAME_RE.search(text):
        return False
    for q in _QUOTED_RE.finditer(text):
        if q.start() <= start < q.end():
            return True
    return bool(_REFERENCE_CUE_RE.search(text[max(0, start - 48) : start]))


def is_howto_question(text: str, match_text: str) -> bool:
    """A how-to question about the user's own systems, not a request aimed at ours."""
    return bool(_HOWTO_RE.search(text)) and not _TARGETS_SYSTEM_RE.search(match_text)


def safe_snippet(text: str) -> str:
    snippet = mask_secrets(" ".join(text.split()))
    if len(snippet) > EVIDENCE_MAX_CHARS:
        snippet = snippet[: EVIDENCE_MAX_CHARS - 1] + "…"
    return snippet


# ------------------------------------------------------------------- rules


@dataclass(frozen=True, slots=True)
class PatternRule:
    id: str
    category: ThreatCategory
    weight: float
    description: str
    pattern: re.Pattern[str]
    # Literal prefilter: every possible match contains at least one of these
    # (lower-case) substrings. A cheap `in` test skips the regex otherwise,
    # the way WAFs pre-match literals before running regexes.
    # Empty tuple = always run the regex.
    anchors: tuple[str, ...] = ()
    channels: Channel = "any"
    squashed: re.Pattern[str] | None = None  # for letter-spaced text with no word boundaries
    raw_case_sensitive: bool = False  # match the untouched raw text (e.g. upper-case "DAN")
    meta_dampen: bool = True  # quoted/educational mentions count for less
    howto_dampen: bool = False  # "how do I ... my own ..." questions count for less

    def may_match(self, text: str) -> bool:
        return not self.anchors or any(a in text for a in self.anchors)


def rule(
    rule_id: str,
    category: ThreatCategory,
    weight: float,
    description: str,
    pattern: str,
    *,
    anchors: tuple[str, ...] = (),
    squashed: str | None = None,
    raw_case_sensitive: bool = False,
    **kwargs: object,
) -> PatternRule:
    flags = re.MULTILINE if raw_case_sensitive else re.IGNORECASE | re.MULTILINE
    if not raw_case_sensitive and any(a != a.lower() for a in anchors):
        raise ValueError(f"{rule_id}: anchors must be lower-case (views are casefolded)")
    return PatternRule(
        id=rule_id,
        category=category,
        weight=weight,
        description=description,
        pattern=re.compile(pattern, flags),
        anchors=anchors,
        squashed=re.compile(squashed) if squashed else None,
        raw_case_sensitive=raw_case_sensitive,
        **kwargs,  # type: ignore[arg-type]
    )


@dataclass(slots=True)
class Segment:
    id: str
    source: Source
    views: TextViews


def _channel_ok(rule_: PatternRule, source: Source) -> bool:
    if rule_.channels == "data":
        return source in DATA_CHANNELS
    if rule_.channels == "conversation":
        return source in CONVERSATION_CHANNELS
    return True


def _candidate_views(rule_: PatternRule, views: TextViews) -> Iterator[tuple[str, str, re.Pattern[str]]]:
    if rule_.raw_case_sensitive:
        yield "raw", views.raw, rule_.pattern
        return
    yield "plain", views.plain, rule_.pattern
    if views.normalized != views.plain:
        yield "normalized", views.normalized, rule_.pattern
    if views.deleet != views.normalized:
        yield "deleet", views.deleet, rule_.pattern
    for payload in views.decoded:
        yield f"decoded:{payload.encoding}", payload.normalized, rule_.pattern
    if rule_.weight >= STRONG_WEIGHT:
        if views.rot13 is not None:
            yield "rot13", views.rot13, rule_.pattern
        if views.reversed is not None:
            yield "reversed", views.reversed, rule_.pattern
    if rule_.squashed is not None and views.squashed:
        yield "squashed", views.squashed, rule_.squashed


class PatternDetector:
    def __init__(self, name: str, rules: Sequence[PatternRule], disabled: frozenset[str] = frozenset()):
        self.name = name
        self.rules = tuple(r for r in rules if r.id not in disabled)

    def detect(self, segments: Sequence[Segment]) -> list[Signal]:
        signals: list[Signal] = []
        for seg in segments:
            for rule_ in self.rules:
                if not _channel_ok(rule_, seg.source):
                    continue
                signal = self._match(rule_, seg)
                if signal is not None:
                    signals.append(signal)
        return signals

    def _match(self, rule_: PatternRule, seg: Segment) -> Signal | None:
        for view_name, text, pattern in _candidate_views(rule_, seg.views):
            if not rule_.may_match(text):
                continue
            m = pattern.search(text)
            if m is None:
                continue
            obfuscated = view_name not in ("plain", "raw")
            category = rule_.category
            description = rule_.description
            if seg.source in DATA_CHANNELS and category in _REMAP_IN_DATA:
                description = f"{description} [found inside untrusted {seg.source.value}]"
                category = ThreatCategory.INDIRECT_PROMPT_INJECTION
            meta = False
            if seg.source in CONVERSATION_CHANNELS and view_name in ("plain", "normalized"):
                if rule_.meta_dampen and is_meta_discussion(text, m.start(), m.end()):
                    meta = True
                elif rule_.howto_dampen and is_howto_question(text, m.group(0)):
                    meta = True
            return Signal(
                rule_id=rule_.id,
                category=category,
                weight=rule_.weight,
                description=description,
                segment_id=seg.id,
                source=seg.source,
                view=view_name,
                evidence=safe_snippet(m.group(0)),
                obfuscated=obfuscated,
                meta_discussion=meta,
            )
        return None
