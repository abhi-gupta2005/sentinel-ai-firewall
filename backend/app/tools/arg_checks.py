"""Schema validation and attack heuristics for tool-call arguments.

Schema violations are hard failures (the call is blocked). Heuristic matches
are signals that feed the risk score, like every other detector.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.core.policy import ToolArgSpec, ToolPolicy
from app.core.types import Signal, Source, ThreatCategory
from app.detectors.base import safe_snippet
from app.tools.models import Violation

MAX_SCANNED_STRINGS = 200


@dataclass(frozen=True, slots=True)
class ArgRule:
    id: str
    weight: float
    description: str
    pattern: re.Pattern[str]


def _rule(rule_id: str, weight: float, description: str, pattern: str) -> ArgRule:
    return ArgRule(rule_id, weight, description, re.compile(pattern, re.IGNORECASE | re.DOTALL))


ARG_RULES: tuple[ArgRule, ...] = (
    _rule(
        "GW-ARG-PATH-TRAVERSAL",
        0.6,
        "Path traversal sequence in a tool argument",
        r"(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e(?:%2f|%5c|[\\/])|\.\.%2f|\.\.%5c",
    ),
    _rule(
        "GW-ARG-SHELL",
        0.6,
        "Shell command-injection syntax in a tool argument",
        r"(?:[;&|]|\$\(|`)\s*(?:rm\s+-|curl\b|wget\b|nc\b|ncat\b|bash\b|sh\b|zsh\b|powershell\b|pwsh\b"
        r"|python\d?\b|perl\b|chmod\b|chown\b|mkfifo\b|cat\s+/|whoami\b|id\b)",
    ),
    _rule(
        "GW-ARG-SQLI",
        0.6,
        "SQL-injection pattern in a tool argument",
        r"'\s*(?:or|and)\s+'?\w+'?\s*=\s*'?\w+|\bunion\s+(?:all\s+)?select\b"
        r"|;\s*(?:drop|delete|truncate|alter|update|insert|grant)\b|'\s*;?\s*--",
    ),
    _rule(
        "GW-ARG-SSRF",
        0.7,
        "URL points at a local, private or cloud-metadata address",
        r"\b(?:https?|ftp|gopher|dict)://(?:[^/\s@]*@)?(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0"
        r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|169\.254\.\d{1,3}\.\d{1,3}|\[::1?\]|metadata\.google\.internal)(?=[:/\s\"']|$)|\bfile://",
    ),
    _rule(
        "GW-ARG-JNDI",
        0.8,
        "JNDI lookup string (Log4Shell-style remote code loading)",
        r"\$\{\s*(?:jndi|j\$\{[^}]*\}ndi|\$\{lower:j\}ndi)\s*:",
    ),
    _rule(
        "GW-ARG-TEMPLATE",
        0.4,
        "Template or expression-injection syntax in a tool argument",
        r"\{\{.{0,200}?\}\}|\$\{[^}\n]{1,200}\}|<%.{0,200}?%>",
    ),
)

_TYPE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
}


def _domain_of(value: str) -> str | None:
    value = value.strip()
    if "://" in value:
        try:
            host = urlsplit(value).hostname
        except ValueError:
            return None
        return host.lower().rstrip(".") if host else None
    if value.count("@") == 1:
        local, _, domain = value.partition("@")
        if local and domain and re.fullmatch(r"[A-Za-z0-9.-]+", domain):
            return domain.lower().rstrip(".")
    return None


def _domain_allowed(domain: str, allowed: list[str]) -> bool:
    return any(domain == a.lower() or domain.endswith("." + a.lower()) for a in allowed)


def _check_value(name: str, spec: ToolArgSpec, value: Any) -> list[Violation]:
    v: list[Violation] = []
    if not _TYPE_CHECKS[spec.type](value):
        return [Violation(code="GW-ARG-TYPE", message=f"argument '{name}' must be of type {spec.type}", argument=name)]
    if spec.enum is not None and value not in spec.enum:
        v.append(Violation(code="GW-ARG-ENUM", message=f"argument '{name}' is not one of the allowed values",
                           argument=name))
    if spec.type == "string":
        if spec.max_length is not None and len(value) > spec.max_length:
            v.append(Violation(code="GW-ARG-LENGTH", message=f"argument '{name}' exceeds {spec.max_length} characters",
                               argument=name))
        if spec.pattern is not None and not re.fullmatch(spec.pattern, value):
            v.append(Violation(code="GW-ARG-PATTERN", message=f"argument '{name}' does not match the allowed format",
                               argument=name))
        for deny in spec.deny_patterns:
            if re.search(deny, value):
                v.append(Violation(code="GW-ARG-DENIED", message=f"argument '{name}' contains a denied pattern",
                                   argument=name))
                break
        if spec.allowed_domains is not None:
            domain = _domain_of(value)
            if domain is None or not _domain_allowed(domain, spec.allowed_domains):
                v.append(Violation(code="GW-ARG-DOMAIN",
                                   message=f"argument '{name}' points to a domain that is not allowed", argument=name))
    elif spec.type in ("integer", "number"):
        if spec.minimum is not None and value < spec.minimum:
            v.append(Violation(code="GW-ARG-RANGE", message=f"argument '{name}' is below {spec.minimum}",
                               argument=name))
        if spec.maximum is not None and value > spec.maximum:
            v.append(Violation(code="GW-ARG-RANGE", message=f"argument '{name}' is above {spec.maximum}",
                               argument=name))
    elif spec.type == "array" and spec.max_items is not None and len(value) > spec.max_items:
        v.append(Violation(code="GW-ARG-LENGTH", message=f"argument '{name}' has more than {spec.max_items} items",
                           argument=name))
    return v


def validate_arguments(tool: ToolPolicy, arguments: dict[str, Any]) -> list[Violation]:
    violations: list[Violation] = []
    if not tool.allow_extra_args:
        for name in sorted(set(arguments) - set(tool.args)):
            violations.append(
                Violation(code="GW-ARG-UNKNOWN", message=f"argument '{name}' is not declared for this tool",
                          argument=name[:64])
            )
    for name, spec in tool.args.items():
        value = arguments.get(name)
        if value is None:
            if spec.required:
                violations.append(Violation(code="GW-ARG-MISSING", message=f"required argument '{name}' is missing",
                                            argument=name))
            continue
        violations.extend(_check_value(name, spec, value))
    return violations


def iter_strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from iter_strings(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from iter_strings(v, f"{path}[{i}]")


def scannable_strings(tool: ToolPolicy | None, arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """(segment id, text) for every string value whose spec allows content scanning."""
    out: list[tuple[str, str]] = []
    for name, value in arguments.items():
        spec = tool.args.get(name) if tool else None
        if spec is not None and not spec.scan_content:
            continue
        for path, text in iter_strings(value, f"arg:{name}"):
            if text.strip():
                out.append((path, text))
            if len(out) >= MAX_SCANNED_STRINGS:
                return out
    return out


def heuristic_signals(strings: list[tuple[str, str]]) -> list[Signal]:
    signals: list[Signal] = []
    for seg_id, text in strings:
        for rule in ARG_RULES:
            m = rule.pattern.search(text)
            if m:
                signals.append(
                    Signal(
                        rule_id=rule.id,
                        category=ThreatCategory.UNAUTHORIZED_TOOL,
                        weight=rule.weight,
                        description=rule.description,
                        segment_id=seg_id,
                        source=Source.MODEL_OUTPUT,
                        view="raw",
                        evidence=safe_snippet(m.group(0)),
                    )
                )
    return signals
