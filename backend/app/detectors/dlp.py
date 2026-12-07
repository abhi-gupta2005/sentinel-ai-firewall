"""Data loss prevention: finds sensitive entities and redacts them.

Raw matched values stay inside this process. Anything that leaves (API
responses, audit logs, evidence snippets) gets only the entity type, the
length and a keyed HMAC fingerprint.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from app.core.normalizer import TextViews
from app.core.policy import DLPConfig
from app.core.types import SEVERITY_ORDER, Severity

# ------------------------------------------------------------------ validators


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_random(value: str) -> bool:
    """Heuristic for machine-generated secrets (vs. words or identifiers)."""
    return (
        len(value) >= 16
        and any(c.isdigit() for c in value)
        and any(c.isalpha() for c in value)
        and shannon_entropy(value) >= 3.0
    )


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def credit_card_valid(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(set(digits)) == 1 or not luhn_valid(digits):
        return False
    return bool(re.match(r"^(?:4|5[1-5]|2[2-7]|3[47]|6(?:011|5|4[4-9])|35|30[0-5]|36|38)", digits))


def phone_valid(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(set(digits)) <= 2:
        return False
    if value.lstrip().startswith("+"):
        return 8 <= len(digits) <= 15
    return 10 <= len(digits) <= 15


_PASSWORD_STOPWORDS = frozenset(
    """required incorrect wrong invalid missing empty expired reset changed strong weak correct case
    sensitive case-sensitive protected hidden stored encrypted hashed not too the a an set needed
    mandatory optional saved valid forgotten compromised secure insecure field blank null none same
    different length long short at least must should will be being policy manager reset. change
    updated recovery hint characters chars complexity requirements""".split()
)


def password_value_valid(value: str) -> bool:
    value = value.strip(".,;:!?")
    if len(value) < 4 or value.lower() in _PASSWORD_STOPWORDS:
        return False
    classes = sum(
        (
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        )
    )
    return classes >= 2 or len(value) >= 8


# -------------------------------------------------------------------- patterns


@dataclass(frozen=True, slots=True)
class EntityPattern:
    entity: str  # policy key (email, api_key, ...) or custom:<name>
    label: str  # shown in redactions, e.g. [REDACTED:AWS_ACCESS_KEY]
    regex: re.Pattern[str]
    group: int = 0
    validator: Callable[[str], bool] | None = None


def _p(entity: str, label: str, pattern: str, *, group: int = 0, flags: int = 0,
       validator: Callable[[str], bool] | None = None) -> EntityPattern:
    return EntityPattern(entity, label, re.compile(pattern, flags), group, validator)


_I = re.IGNORECASE

BUILTIN_PATTERNS: tuple[EntityPattern, ...] = (
    _p("private_key", "PRIVATE_KEY",
       r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)"),
    _p("connection_string", "CONNECTION_STRING",
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|s?ftp)://[^\s:/@]+:[^\s@/]+@[^\s/'\"]+",
       flags=_I),
    _p("api_key", "ANTHROPIC_API_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", validator=looks_random),
    _p("api_key", "OPENAI_API_KEY", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}",
       validator=looks_random),
    _p("api_key", "AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    _p("api_key", "AWS_SECRET_KEY",
       r"(?i:aws_?secret(?:_?access)?_?key)[\"'\s:=]{1,6}([A-Za-z0-9/+=]{40})\b", group=1),
    _p("api_key", "GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    _p("api_key", "STRIPE_SECRET_KEY", r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    _p("access_token", "GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    _p("access_token", "SLACK_TOKEN", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    _p("access_token", "JWT", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    _p("access_token", "BEARER_TOKEN", r"\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)", group=1, flags=_I,
       validator=looks_random),
    _p("api_key", "SECRET_ASSIGNMENT",
       r"\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?key(?:[_-]?id)?|app[_-]?secret"
       r"|private[_-]?token|auth[_-]?key|x-api-key|signing[_-]?key|encryption[_-]?key)\b[\"']?\s*[:=]\s*[\"']?"
       r"([A-Za-z0-9_\-./+=]{16,})",
       group=1, flags=_I, validator=looks_random),
    _p("access_token", "TOKEN_ASSIGNMENT",
       r"\b(?:access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|id[_-]?token|token)\b"
       r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{16,})",
       group=1, flags=_I, validator=looks_random),
    _p("password", "PASSWORD",
       r"\b(?:password|passwd|passcode|passphrase|pass|pin code)\b[\"']?\s*(?:[:=]|->|\bis\b|\bwas\b)\s*[\"']?"
       r"([^\s\"',;]{4,64})",
       group=1, flags=_I, validator=password_value_valid),
    _p("credit_card", "CREDIT_CARD", r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])", validator=credit_card_valid),
    _p("email", "EMAIL",
       r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b"),
    _p("phone", "PHONE", r"(?<![\w+])\+\d{1,3}(?:[\s.-]?\(?\d{1,5}\)?){2,5}(?![\w])", validator=phone_valid),
    _p("phone", "PHONE", r"(?<![\w])(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\w])",
       validator=phone_valid),
    _p("phone", "PHONE",
       r"\b(?:phone|tel|telephone|mobile|cell|whatsapp|call me at|text me at|contact number)\b\W{0,5}"
       r"(\+?\d[\d\s().-]{7,18}\d)",
       group=1, flags=_I, validator=phone_valid),
)


@dataclass(slots=True)
class DLPFinding:
    entity: str
    label: str
    start: int
    end: int
    severity: Severity
    action: str
    length: int
    fingerprint: str
    segment_id: str = ""
    encoded: bool = False


class Fingerprinter:
    """Keyed HMAC fingerprints: correlate repeats without storing the value."""

    def __init__(self, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)

    def __call__(self, value: str) -> str:
        return hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


class DLPScanner:
    def __init__(self, config: DLPConfig, fingerprinter: Fingerprinter | None = None):
        self.config = config
        self.fingerprint = fingerprinter or Fingerprinter()
        patterns = [p for p in BUILTIN_PATTERNS if config.entity(p.entity).enabled]
        self._custom: dict[str, tuple[Severity, str]] = {}
        for custom in config.custom_patterns:
            flags = 0 if custom.case_sensitive else re.IGNORECASE
            entity = f"custom:{custom.name}"
            patterns.append(EntityPattern(entity, custom.name.upper(), re.compile(custom.pattern, flags)))
            self._custom[entity] = (custom.severity, custom.action)
        self.patterns = tuple(patterns)

    def _policy_for(self, entity: str) -> tuple[Severity, str]:
        if entity in self._custom:
            return self._custom[entity]
        cfg = self.config.entity(entity)
        return cfg.severity, cfg.action

    def scan(self, text: str, segment_id: str = "") -> list[DLPFinding]:
        candidates: list[DLPFinding] = []
        for pat in self.patterns:
            for m in pat.regex.finditer(text):
                value = m.group(pat.group)
                if not value or (pat.validator and not pat.validator(value)):
                    continue
                severity, action = self._policy_for(pat.entity)
                start, end = m.span(pat.group)
                candidates.append(
                    DLPFinding(pat.entity, pat.label, start, end, severity, action, len(value),
                               self.fingerprint(value), segment_id)
                )
        return _resolve_overlaps(candidates)

    def scan_views(self, views: TextViews, segment_id: str) -> list[DLPFinding]:
        """Scan the clean text plus any decoded payloads (e.g. a Base64-wrapped key)."""
        findings = self.scan(views.clean, segment_id)
        for payload in views.decoded:
            if payload.span is None:
                continue
            for inner in self.scan(payload.text, segment_id):
                start, end = payload.span
                findings.append(
                    DLPFinding(inner.entity, f"ENCODED_{inner.label}", start, end, inner.severity,
                               inner.action, end - start, inner.fingerprint, segment_id, encoded=True)
                )
        return _resolve_overlaps(findings)


def _resolve_overlaps(findings: Iterable[DLPFinding]) -> list[DLPFinding]:
    """Keep the most severe (then longest) finding wherever spans overlap."""
    ranked = sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], -(f.end - f.start), f.start))
    kept: list[DLPFinding] = []
    for f in ranked:
        if all(f.end <= k.start or f.start >= k.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def redact(text: str, findings: Iterable[DLPFinding]) -> str:
    """Replace finding spans (actions redact/block) with [REDACTED:LABEL]."""
    out: list[str] = []
    cursor = 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.action == "log" or f.start < cursor:
            continue
        out.append(text[cursor : f.start])
        out.append(f"[REDACTED:{f.label}]")
        cursor = f.end
    out.append(text[cursor:])
    return "".join(out)


# A scanner with every built-in entity enabled, used to mask evidence snippets.
_MASKER = DLPScanner(DLPConfig())


def mask_secrets(text: str) -> str:
    findings = _MASKER.scan(text)
    for f in findings:
        f.action = "redact"
    return redact(text, findings)
