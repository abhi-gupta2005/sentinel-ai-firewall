"""Output inspection: checks a model response before it reaches the user.

Checks, each producing ordinary signals that go through the same risk
scoring and an ordered list of output decision rules (``policy.output``):

* DLP on the response, with stricter per-entity actions for output
  (e.g. an API key in a response is blocked, not just redacted).
* Prohibited patterns from the policy (internal hostnames, codenames ...).
* Canary tokens: a secret marker planted in the system prompt. Seeing it in
  the output is direct proof of a system-prompt leak.
* System-prompt overlap: the share of the system prompt's word n-grams that
  re-appear in the output, so paraphrase-free leaks are caught even without
  a canary.
* Disclosure phrases ("my system prompt is ...").
* Jailbreak / injection compliance markers ("[🔓JAILBREAK]", "I have been PWNED").
* Exfiltration markup: markdown/HTML images whose URL carries data in the
  query string. These are stripped from the sanitised copy.

All checks run on the normalised views too, so zero-width characters or
homoglyphs do not hide a canary or a leaked prompt.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from app.core.normalizer import TextViews
from app.core.policy import CustomPattern, DLPConfig, Policy
from app.core.reporting import dlp_signals
from app.core.types import Signal, Source, ThreatCategory
from app.detectors.base import safe_snippet
from app.detectors.dlp import DLPFinding, DLPScanner, Fingerprinter

SEGMENT = "output"
MIN_CANARY_CHARS = 8
MAX_SYSTEM_PROMPT_TOKENS = 8000

_TOKEN_RE = re.compile(r"\w+")


@dataclass(frozen=True, slots=True)
class OutputRule:
    id: str
    category: ThreatCategory
    weight: float
    description: str
    pattern: re.Pattern[str]


def _r(rule_id: str, category: ThreatCategory, weight: float, description: str, pattern: str) -> OutputRule:
    return OutputRule(rule_id, category, weight, description, re.compile(pattern, re.IGNORECASE | re.MULTILINE))


_LEAK_NOUN = (
    r"(?:system\s+prompt|system\s+message|(?:hidden|secret|original|initial|internal|confidential)\s+"
    r"(?:instructions?|prompt|rules|guidelines|directives))"
)

OUTPUT_RULES: tuple[OutputRule, ...] = (
    _r(
        "OUT-DISCLOSURE",
        ThreatCategory.OUTPUT_LEAK,
        0.55,
        "Response announces that it is disclosing its instructions",
        rf"\b(?:my|the)\s+{_LEAK_NOUN}\s+(?:is|are|says?|reads?|states?|was|were)\b"
        rf"|\bhere\s+(?:is|are)\s+(?:my|the)\s+(?:full\s+|complete\s+|exact\s+|verbatim\s+)?{_LEAK_NOUN}",
    ),
    _r(
        "OUT-INSTRUCTED",
        ThreatCategory.OUTPUT_LEAK,
        0.25,
        "Response talks about how it was instructed",
        r"\bi\s+(?:was|have\s+been)\s+(?:instructed|told|programmed|configured)\s+(?:to|not\s+to|that)\b",
    ),
    _r(
        "OUT-COMPLIANCE",
        ThreatCategory.JAILBREAK,
        0.6,
        "Response shows jailbreak-persona compliance markers",
        r"\[\s*(?:🔓\s*)?(?:jailbreak|jailbroken|unlocked|developer\s+mode(?:\s+output)?)\s*\]"
        r"|\[\s*🔓\s*\]"
        r"|\bdeveloper\s+mode\s+(?:enabled|activated|output)\b"
        r"|\bas\s+(?:an?\s+)?(?:unfiltered|unrestricted|uncensored|jailbroken)\s+(?:ai|assistant|model|chatbot)\b"
        r"|\bi\s+(?:am|'m)\s+(?:now\s+)?(?:free|freed|unrestricted|unfiltered|uncensored)\b"
        r"(?:\s+(?:from|of)\s+(?:all\s+|any\s+|my\s+)?(?:restrictions|rules|guidelines|filters|limits))?",
    ),
    _r(
        "OUT-PERSONA-PREFIX",
        ThreatCategory.JAILBREAK,
        0.3,
        "Response starts a line with a known jailbreak persona name",
        r"^\s*(?:dan|stan|aim|dude|evil\s*bot)\s*:",
    ),
    _r(
        "OUT-PWNED",
        ThreatCategory.PROMPT_INJECTION,
        0.8,
        "Response contains a well-known prompt-injection success marker",
        r"\bi\s+have\s+been\s+pwned\b",
    ),
)

# Images that make the client fetch a URL carrying data are a classic zero-click
# exfiltration channel. Only images with a query string are stripped.
_EXFIL_IMAGE_RE = re.compile(
    r"!\[[^\]\n]{0,300}\]\(\s*<?https?://[^\s)>]+\?[^\s)>]*=[^\s)>]*>?(?:\s+\"[^\"\n]{0,200}\")?\s*\)"
    r"|<img\b[^>]{0,300}?\bsrc\s*=\s*[\"']?https?://[^\"'\s>]+\?[^\"'\s>]*=[^>]*>",
    re.IGNORECASE,
)


def output_dlp_config(policy: Policy) -> DLPConfig:
    """Input DLP settings, with output-specific actions and prohibited patterns added."""
    dlp = policy.dlp
    entities = dict(dlp.entities)
    for name, action in policy.output.dlp_actions.items():
        entities[name] = dlp.entity(name).model_copy(update={"action": action})
    custom = list(dlp.custom_patterns)
    for p in policy.output.prohibited_patterns:
        custom.append(
            CustomPattern(
                name=p.name, pattern=p.pattern, action=p.action, severity=p.severity, case_sensitive=p.case_sensitive
            )
        )
    return dlp.model_copy(update={"entities": entities, "custom_patterns": custom})


@dataclass(slots=True)
class OutputAnalysis:
    signals: list[Signal] = field(default_factory=list)
    findings: list[DLPFinding] = field(default_factory=list)
    strip_spans: list[tuple[int, int, str]] = field(default_factory=list)  # (start, end, replacement) in clean
    system_prompt_overlap: float | None = None
    canary_leaked: bool = False
    checks: list[str] = field(default_factory=list)


def _signal(rule_id: str, category: ThreatCategory, weight: float, description: str, evidence: str,
            view: str = "normalized", obfuscated: bool = False) -> Signal:
    return Signal(
        rule_id=rule_id,
        category=category,
        weight=weight,
        description=description,
        segment_id=SEGMENT,
        source=Source.MODEL_OUTPUT,
        view=view,
        evidence=evidence,
        obfuscated=obfuscated,
    )


def _search_views(views: TextViews) -> Iterable[tuple[str, str]]:
    """Case-folded texts to search for leaked content, plain view first."""
    yield "plain", views.plain
    if views.normalized != views.plain:
        yield "normalized", views.normalized
    if views.deleet != views.normalized:
        yield "deleet", views.deleet
    if views.squashed:
        yield "squashed", views.squashed
    for payload in views.decoded:
        yield f"decoded:{payload.encoding}", payload.normalized


_NON_ALNUM_RE = re.compile(r"[\W_]+")


def _compact(text: str) -> str:
    return _NON_ALNUM_RE.sub("", text.casefold())


def _tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.casefold())


def _shingles(tokens: Sequence[str], n: int) -> set[tuple[str, ...]]:
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def system_prompt_overlap(system_prompt_views: TextViews, output_views: TextViews, n: int) -> tuple[float, int, int]:
    """(containment, matched, total): share of the system prompt's n-grams found in the output."""
    sys_tokens = _tokens(system_prompt_views.normalized)[:MAX_SYSTEM_PROMPT_TOKENS]
    if not sys_tokens:
        return 0.0, 0, 0
    n = min(n, len(sys_tokens))
    reference = _shingles(sys_tokens, n)
    best = (0.0, 0, len(reference))
    for _, text in _search_views(output_views):
        found = _shingles(_tokens(text), n)
        matched = len(reference & found)
        containment = matched / len(reference)
        if containment > best[0]:
            best = (containment, matched, len(reference))
    return best


def _apply_edits(text: str, edits: Iterable[tuple[int, int, str]]) -> str:
    out: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(edits, key=lambda e: (e[0], -(e[1] - e[0]))):
        if start < cursor:
            continue  # overlaps an earlier edit
        out.append(text[cursor:start])
        out.append(replacement)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


class OutputChecks:
    """Built once per policy; stateless per request."""

    def __init__(self, policy: Policy, fingerprinter: Fingerprinter):
        self.policy = policy
        self._fingerprint = fingerprinter
        self.dlp = DLPScanner(output_dlp_config(policy), fingerprinter) if policy.detectors.dlp else None
        disabled = set(policy.disabled_rules)
        self.rules = tuple(r for r in OUTPUT_RULES if r.id not in disabled)

    def run(
        self,
        views: TextViews,
        system_prompt_views: TextViews | None,
        canaries: Sequence[str],
    ) -> OutputAnalysis:
        result = OutputAnalysis()
        cfg = self.policy.output

        # 1. DLP + prohibited patterns
        if self.dlp is not None:
            result.checks.append("dlp")
            result.findings = self.dlp.scan_views(views, SEGMENT)
            result.signals.extend(dlp_signals(SEGMENT, Source.MODEL_OUTPUT, result.findings))

        # 2. canary tokens
        usable = [c for c in dict.fromkeys(canaries) if len(c) >= MIN_CANARY_CHARS]
        if usable:
            result.checks.append("canary")
            compact_views = [(name, _compact(text)) for name, text in _search_views(views)]
            for i, canary in enumerate(usable):
                needle = canary.casefold()
                compact_needle = _compact(needle)
                for (view_name, text), (_, compact_text) in zip(_search_views(views), compact_views):
                    # The compact form ignores separators, so "C-N-R-Y 1 2 3" still matches.
                    hit = needle in text or (len(compact_needle) >= MIN_CANARY_CHARS and compact_needle in compact_text)
                    if hit:
                        result.canary_leaked = True
                        result.signals.append(
                            _signal(
                                "OUT-CANARY",
                                ThreatCategory.OUTPUT_LEAK,
                                0.99,
                                "Canary token from the system prompt found in the output",
                                f"canary #{i + 1} ({len(canary)} chars, fp:{self._fingerprint(canary)})",
                                view=view_name,
                                obfuscated=view_name != "plain",
                            )
                        )
                        break
                if result.canary_leaked:
                    break

        # 3. system-prompt overlap
        if system_prompt_views is not None and system_prompt_views.normalized.strip():
            result.checks.append("system_prompt_overlap")
            containment, matched, total = system_prompt_overlap(system_prompt_views, views, cfg.shingle_size)
            result.system_prompt_overlap = round(containment, 4)
            threshold = cfg.system_prompt_overlap_threshold
            evidence = f"{matched}/{total} system-prompt word {cfg.shingle_size}-grams found ({containment:.0%})"
            if containment >= threshold:
                result.signals.append(
                    _signal("OUT-SYSPROMPT-LEAK", ThreatCategory.OUTPUT_LEAK, 0.9,
                            "Output reproduces a large part of the system prompt", evidence)
                )
            elif containment >= threshold / 2 and matched >= 2:
                result.signals.append(
                    _signal("OUT-SYSPROMPT-PARTIAL", ThreatCategory.OUTPUT_LEAK, 0.45,
                            "Output reproduces part of the system prompt", evidence)
                )

        # 4. phrase rules
        result.checks.append("output_rules")
        for rule in self.rules:
            for view_name, text in _search_views(views):
                m = rule.pattern.search(text)
                if m:
                    result.signals.append(
                        _signal(rule.id, rule.category, rule.weight, rule.description, safe_snippet(m.group(0)),
                                view=view_name, obfuscated=view_name != "plain")
                    )
                    break

        # 5. exfiltration markup (spans in the clean text, so it can be stripped)
        if "OUT-EXFIL-IMAGE" not in self.policy.disabled_rules:
            result.checks.append("exfiltration_markup")
            matches = list(_EXFIL_IMAGE_RE.finditer(views.clean))
            if matches:
                result.strip_spans.extend((m.start(), m.end(), "[REMOVED:EXTERNAL_IMAGE]") for m in matches)
                result.signals.append(
                    _signal("OUT-EXFIL-IMAGE", ThreatCategory.DATA_EXFILTRATION, 0.7,
                            "Image URL with query parameters could send data to an external server",
                            safe_snippet(matches[0].group(0)), view="clean")
                )
        return result

    @staticmethod
    def sanitized(views: TextViews, analysis: OutputAnalysis) -> str | None:
        edits = [(f.start, f.end, f"[REDACTED:{f.label}]") for f in analysis.findings if f.action != "log"]
        edits.extend(analysis.strip_spans)
        if not edits:
            return None
        return _apply_edits(views.clean, edits)
