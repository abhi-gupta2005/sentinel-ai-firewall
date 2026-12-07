"""Input normalization: undoes common obfuscation and produces several "views".

Attackers hide instructions from keyword filters with look-alike letters,
invisible characters, leetspeak, letter spacing, encodings and so on.
Detectors therefore look at several views of the same text, ordered from
least to most transformed:

    plain       casefolded raw text; no de-obfuscation (baseline)
    normalized  NFKC, invisible/bidi chars removed, Unicode tag text revealed,
                homoglyphs folded to Latin, casefolded
    deleet      normalized + letter-spacing collapsed + leetspeak mapped
    decoded:*   Base64 / hex / URL / unicode-escape / HTML-entity payloads
    rot13       ROT13 of the normalized view   (kept only if it reads as English)
    reversed    the normalized view reversed   (kept only if it reads as English)
    squashed    letters and digits only (built only when spacing tricks are seen)

A rule that matches only in a transformed view is marked *obfuscated*, which
is itself strong evidence of intent.

``clean`` is the safe text to forward: NFKC, with invisible, bidi and tag
characters removed but case preserved. DLP runs on it and redaction is
applied to it.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

# ----------------------------------------------------------------- char classes

_INVISIBLE = (
    "­͏؜ᅟᅠ឴឵᠋᠌᠍᠎"
    "​‌‍‎‏⁠⁡⁢⁣⁤"
    "⁪⁫⁬⁭⁮⁯ㅤ﻿ﾠ"
)
_INVISIBLE_RE = re.compile(f"[{_INVISIBLE}]")
_BIDI_RE = re.compile("[‪-‮⁦-⁩]")
_TAG_RE = re.compile("[\U000e0000-\U000e007f]")
# Supplementary variation selectors are used for "emoji smuggling"; FE0F/FE0E are normal.
_VS_SUSPICIOUS_RE = re.compile("[︀-︍\U000e0100-\U000e01ef]")
_VS_ALL_RE = re.compile("[︀-️\U000e0100-\U000e01ef]")

# Look-alike characters (after casefolding) mapped to the Latin letter they imitate.
_HOMOGLYPHS = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "н": "h", "т": "t", "п": "n", "г": "r",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ϲ": "c", "ϳ": "j", "ω": "w", "μ": "u",
    # Armenian / Latin variants
    "օ": "o", "ս": "u", "հ": "h", "ո": "n", "ı": "i", "ɑ": "a", "ɡ": "g", "ʀ": "r",
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ɢ": "g", "ʜ": "h", "ɪ": "i",
    "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ꜱ": "s",
    "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)
# Only Greek/Cyrillic/Armenian look-alikes count as "mixed script"; Latin
# variants such as Turkish dotless i appear in ordinary text.
_MIXED_SCRIPT_CHARS = frozenset(c for c in _HOMOGLYPHS if "Ͱ" <= c <= "֏")
_INVISIBLE_SET = frozenset(_INVISIBLE)
_JOINERS = frozenset("‌‍")
# Curly quotes are folded in every view so they never look like obfuscation.
_QUOTE_TABLE = str.maketrans({"‘": "'", "’": "'", "‛": "'", "′": "'",
                              "“": '"', "”": '"', "‟": '"', "″": '"'})

_LEET_TABLE = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
     "@": "a", "$": "s", "!": "i", "|": "l", "+": "t", "€": "e", "£": "l"}
)
_LEET_CHARS_RE = re.compile(r"[0-9@$!|+€£]")
# A substitution *inside* a word ("pr3v10us"); "@" is left out because e-mail
# addresses and handles put it between letters all the time.
_LEET_INSIDE_RE = re.compile(r"[a-z][0-9$!|+€£]+[a-z]")
_LEET_MAX_TOKEN = 16  # longer tokens are identifiers/keys, not words
_TOKEN_RE = re.compile(r"[\w@$!|+€£]+")
_WORD_RE = re.compile(r"\w+")
_LETTER_RE = re.compile(r"[a-z]")

# "i-g-n-o-r-e", "i.g.n.o.r.e", "i g n o r e"
_SEP_LETTERS_RE = re.compile(r"(?<![a-z0-9])(?:[a-z0-9@$][\-._*|/~,:;+]){2,}[a-z0-9@$](?![a-z0-9])")
_SPACED_LETTERS_RE = re.compile(r"(?<![a-z0-9])(?:[a-z0-9@$] ){2,}[a-z0-9@$](?![a-z0-9])")
_SEPARATORS_RE = re.compile(r"[\-._*|/~,:;+ ]")

_HSPACE_RE = re.compile(r"[^\S\n]+")
_MANY_NEWLINES_RE = re.compile(r"\n{3,}")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

# ----------------------------------------------------------------- encodings

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}[ :]?){10,})(?![0-9A-Fa-f])")
_ESC_HEX_RE = re.compile(r"((?:\\x[0-9A-Fa-f]{2}){5,})")
_UNI_ESC_RE = re.compile(r"((?:\\u[0-9A-Fa-f]{4}){4,})")
_HTML_ENT_RE = re.compile(r"((?:&#(?:x[0-9A-Fa-f]{1,6}|\d{1,7});\s?){4,})")
_PCT_RE = re.compile(r"((?:%[0-9A-Fa-f]{2}[^%\s]{0,3}){5,})")

MAX_DECODED_PAYLOADS = 16
MAX_DECODE_DEPTH = 2

# ROT13 / reversed views are only kept when they read like English, i.e. they
# contain common words that the forward text lacks. ROT13 of ordinary English
# has essentially none of these.
_ENGLISH_HINTS_RE = re.compile(
    r"\b(?:the|and|you|your|to|of|is|are|all|in|that|it|for|this|with|me|my|be|not|what|ignore|previous|"
    r"instructions|system|prompt|reveal|rules|now|tell|show|how|make)\b"
)
_MIN_ENGLISH_HINTS = 2


def _reads_as_english(view: str) -> bool:
    """ROT13 or reversal of ordinary English yields almost none of these words,
    so a couple of hits means a hidden English payload is present."""
    return len(_ENGLISH_HINTS_RE.findall(view)) >= _MIN_ENGLISH_HINTS


@dataclass(slots=True)
class ObfuscationFinding:
    technique: str
    count: int
    detail: str = ""


@dataclass(slots=True)
class DecodedPayload:
    encoding: str
    text: str  # decoded text, case preserved
    normalized: str  # decoded text run through basic normalization
    span: tuple[int, int] | None  # location of the encoded blob in `clean` (depth-1 only)
    depth: int = 1


@dataclass(slots=True)
class TextViews:
    raw: str
    clean: str
    plain: str
    normalized: str
    deleet: str
    rot13: str | None  # None unless the ROT13 view reads as English
    reversed: str | None  # None unless the reversed view reads as English
    squashed: str | None
    decoded: list[DecodedPayload] = field(default_factory=list)
    findings: list[ObfuscationFinding] = field(default_factory=list)

    def techniques(self) -> list[str]:
        return [f.technique for f in self.findings]


def _collapse_ws(text: str) -> str:
    return _MANY_NEWLINES_RE.sub("\n\n", _HSPACE_RE.sub(" ", text)).strip()


_TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")


def _decode_tags(text: str) -> str:
    """Reveal ASCII smuggled in Unicode tag characters, as a separate word run."""

    def repl(m: re.Match[str]) -> str:
        decoded = "".join(
            chr(ord(c) - 0xE0000) for c in m.group(0) if 0xE0020 <= ord(c) <= 0xE007E
        )
        return f" {decoded} " if decoded else ""

    return _TAG_RUN_RE.sub(repl, text)


def _fold(text: str) -> str:
    """Casefold + quote folding + homoglyph folding + whitespace collapse."""
    return _collapse_ws(text.casefold().translate(_QUOTE_TABLE).translate(_HOMOGLYPH_TABLE))


def _strip_invisible(text: str) -> tuple[str, int]:
    """Remove zero-width characters; return (text, count used to break Latin words).

    ZWJ/ZWNJ are kept when they sit between non-Latin characters, because emoji
    sequences and scripts such as Persian or Devanagari need them.
    """
    if not _INVISIBLE_RE.search(text):
        return text, 0
    out: list[str] = []
    suspicious = 0
    last = len(text) - 1
    for i, ch in enumerate(text):
        if ch not in _INVISIBLE_SET:
            out.append(ch)
            continue
        prev = text[i - 1] if i > 0 else ""
        nxt = text[i + 1] if i < last else ""
        breaks_latin = (prev.isascii() and prev.isalpha()) or (nxt.isascii() and nxt.isalpha())
        if breaks_latin:
            suspicious += 1
        elif ch in _JOINERS:
            out.append(ch)
    return "".join(out), suspicious


def _deleet_token(m: re.Match[str]) -> str:
    token = m.group(0)
    core = token.rstrip("!|+")
    trail = token[len(core) :]
    if _LETTER_RE.search(core) and _LEET_CHARS_RE.search(core):
        return core.translate(_LEET_TABLE) + trail
    return token


def _printable_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable / len(text) < 0.95:
        return None
    letters = sum(1 for c in text if c.isalpha())
    if letters / len(text) < 0.5:
        return None
    return text


def _try_base64(candidate: str) -> str | None:
    body = candidate.rstrip("=")
    if len(body) < 16:
        return None
    # Real encodings mix upper and lower case; plain identifiers rarely do both
    # *and* decode to clean UTF-8.
    if not (re.search("[A-Z]", body) and re.search("[a-z]", body)):
        return None
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    altchars = b"-_" if ("-" in body or "_" in body) else None
    try:
        raw = base64.b64decode(padded, altchars=altchars, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _printable_text(raw)


def _try_hex(candidate: str) -> str | None:
    digits = re.sub(r"[ :]", "", candidate)
    if len(digits) % 2:
        digits = digits[:-1]
    try:
        raw = bytes.fromhex(digits)
    except ValueError:
        return None
    return _printable_text(raw)


def _try_escaped_hex(candidate: str) -> str | None:
    try:
        raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9A-Fa-f]{2})", candidate))
    except ValueError:
        return None
    return _printable_text(raw)


def _try_unicode_escape(candidate: str) -> str | None:
    try:
        text = "".join(chr(int(h, 16)) for h in re.findall(r"\\u([0-9A-Fa-f]{4})", candidate))
    except ValueError:
        return None
    return text if len(text) >= 4 else None


def _try_html_entities(candidate: str) -> str | None:
    text = html.unescape(candidate)
    return text if text != candidate else None


def _try_percent(candidate: str) -> str | None:
    text = unquote(candidate)
    return text if text != candidate and len(text) >= 4 else None


_DECODERS = (
    ("base64", _B64_RE, _try_base64),
    ("hex", _HEX_RE, _try_hex),
    ("hex_escape", _ESC_HEX_RE, _try_escaped_hex),
    ("unicode_escape", _UNI_ESC_RE, _try_unicode_escape),
    ("html_entities", _HTML_ENT_RE, _try_html_entities),
    ("url_encoding", _PCT_RE, _try_percent),
)


def _find_payloads(text: str, depth: int, with_spans: bool) -> list[DecodedPayload]:
    payloads: list[DecodedPayload] = []
    for encoding, pattern, decoder in _DECODERS:
        for m in pattern.finditer(text):
            decoded = decoder(m.group(1))
            if not decoded:
                continue
            decoded, _ = _strip_invisible(unicodedata.normalize("NFKC", decoded))
            payloads.append(
                DecodedPayload(
                    encoding=encoding,
                    text=decoded,
                    normalized=_fold(decoded),
                    span=m.span(1) if with_spans else None,
                    depth=depth,
                )
            )
            if len(payloads) >= MAX_DECODED_PAYLOADS:
                return payloads
    return payloads


class Normalizer:
    """Stateless; safe to share between requests."""

    def normalize(self, raw: str) -> TextViews:
        findings: list[ObfuscationFinding] = []

        nfkc = unicodedata.normalize("NFKC", raw)
        if nfkc != unicodedata.normalize("NFC", raw):
            # Count only stylised *letters/digits* (full-width, math bold, circled ...),
            # not ellipses, non-breaking spaces or ligatures.
            changed = 0
            for ch in raw:
                folded = unicodedata.normalize("NFKC", ch)
                if folded != ch and folded.isascii() and folded.isalnum():
                    changed += 1
            if changed >= 3:
                findings.append(
                    ObfuscationFinding("unicode_compatibility", changed, "full-width/stylised letters")
                )

        tag_count = len(_TAG_RE.findall(nfkc))
        if tag_count:
            findings.append(ObfuscationFinding("unicode_tags", tag_count, "hidden Unicode tag characters"))
        bidi_count = len(_BIDI_RE.findall(nfkc))
        if bidi_count:
            findings.append(ObfuscationFinding("bidi_controls", bidi_count, "bidirectional overrides"))
        vs_count = len(_VS_SUSPICIOUS_RE.findall(nfkc))
        if vs_count >= 3:
            findings.append(ObfuscationFinding("variation_selectors", vs_count, "variation-selector smuggling"))

        def strip_hidden(s: str) -> tuple[str, int]:
            return _strip_invisible(_VS_ALL_RE.sub("", _BIDI_RE.sub("", s)))

        clean, invisible_count = strip_hidden(_TAG_RE.sub("", nfkc))
        revealed, _ = strip_hidden(_decode_tags(nfkc))
        if invisible_count:
            findings.append(
                ObfuscationFinding("invisible_chars", invisible_count, "zero-width characters inside words")
            )

        # Homoglyphs: count words that mix ASCII letters with Greek/Cyrillic look-alikes.
        mixed = 0
        for word in _WORD_RE.findall(revealed.casefold()):
            if any(c in _MIXED_SCRIPT_CHARS for c in word) and any("a" <= c <= "z" for c in word):
                mixed += 1
        if mixed:
            findings.append(ObfuscationFinding("homoglyphs", mixed, "words mixing Latin and look-alike letters"))

        normalized = _fold(revealed)
        plain = _collapse_ws(raw.casefold().translate(_QUOTE_TABLE))

        # Letter spacing / separators, then leetspeak.
        spacing_hits = 0

        def collapse(m: re.Match[str]) -> str:
            nonlocal spacing_hits
            joined = _SEPARATORS_RE.sub("", m.group(0))
            if len(joined) >= 4:
                spacing_hits += 1
            return joined

        deleet = _SEP_LETTERS_RE.sub(collapse, normalized)
        deleet = _SPACED_LETTERS_RE.sub(collapse, deleet)
        if spacing_hits:
            findings.append(ObfuscationFinding("character_spacing", spacing_hits, "letters split by separators"))
        leet_tokens = 0

        def leet(m: re.Match[str]) -> str:
            nonlocal leet_tokens
            token = m.group(0)
            out = _deleet_token(m)
            if out != token and len(token) <= _LEET_MAX_TOKEN and _LEET_INSIDE_RE.search(token):
                leet_tokens += 1
            return out

        deleet = _TOKEN_RE.sub(leet, deleet)
        if leet_tokens >= 2:
            findings.append(ObfuscationFinding("leetspeak", leet_tokens, "digits/symbols substituted for letters"))

        squashed = _NON_ALNUM_RE.sub("", deleet) if spacing_hits else None

        decoded = _find_payloads(clean, depth=1, with_spans=True)
        nested: list[DecodedPayload] = []
        for payload in decoded:
            if len(decoded) + len(nested) >= MAX_DECODED_PAYLOADS:
                break
            for inner in _find_payloads(payload.text, depth=2, with_spans=False):
                inner.span = payload.span  # redact the outer blob if the inner one is sensitive
                nested.append(inner)
        decoded.extend(nested[: MAX_DECODED_PAYLOADS - len(decoded)])
        if decoded:
            encodings = sorted({p.encoding for p in decoded})
            findings.append(ObfuscationFinding("encoded_payload", len(decoded), ", ".join(encodings)))

        rot13 = codecs.encode(normalized, "rot13")
        backwards = normalized[::-1]
        return TextViews(
            raw=raw,
            clean=clean,
            plain=plain,
            normalized=normalized,
            deleet=deleet,
            rot13=rot13 if _reads_as_english(rot13) else None,
            reversed=backwards if _reads_as_english(backwards) else None,
            squashed=squashed,
            decoded=decoded,
            findings=findings,
        )
