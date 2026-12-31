"""Secret and PII detectors (phase 5). Pure functions over text: no I/O, no request context.

`scan(text)` returns non-overlapping findings; `redact(text, findings)` replaces them with numbered
placeholders. Matched values must never be logged: callers log `Finding.type` counts only.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from itertools import accumulate

from .disguise import plain, visible

SECRETS = "secrets"
PII = "pii"


@dataclass(frozen=True)
class Finding:
    type: str        # e.g. "email", "aws_access_key"
    category: str    # SECRETS or PII
    start: int
    end: int


# ---------------------------------------------------------------- checksums

def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


def _card_brand_ok(d: str) -> bool:
    """Known issuer prefixes and lengths; cuts false positives from Luhn-valid digit runs (1 in 10 pass)."""
    n = len(d)
    if d[0] == "4":
        return n in (13, 16, 19)                                    # Visa
    if 51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720:
        return n == 16                                              # Mastercard
    if d[:2] in ("34", "37"):
        return n == 15                                              # Amex
    if d[:4] == "6011" or d[:2] == "65" or 644 <= int(d[:3]) <= 649:
        return n in (16, 19)                                        # Discover (65 is shared with RuPay)
    if d[:2] in ("60", "81", "82") or d[:3] == "508":
        return n == 16                                              # RuPay
    if 3528 <= int(d[:4]) <= 3589:
        return n in (16, 19)                                        # JCB
    return False


def _card_ok(match: str) -> bool:
    d = _digits(match)
    return luhn_ok(d) and _card_brand_ok(d)


def _jwt_header_ok(head: str) -> bool:
    try:
        obj = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return False
    return isinstance(obj, dict) and "alg" in obj


def _digits(s: str) -> str:
    return re.sub("[^0-9]", "", s)


# ---------------------------------------------------------------- patterns
# (type, category, regex or a function that returns spans, validator or None). Order is priority: when spans overlap, the earlier
# detector wins, so specific/checksummed types come before loose ones (phone last).

_NB = r"(?<![A-Za-z0-9_])"   # not preceded by a word character
_NA = r"(?![A-Za-z0-9_])"    # not followed by one

# Secrets with a distinctive format are found next to other letters too (`key_AKIA...`, `AKIA..._old`). Personal data and
# plain `sk-` keys need a word boundary: without it, `task-management-for-teams` has an `sk-` key in it.
_DETECTORS: list[tuple[str, str, re.Pattern[str] | Callable[[str], list[tuple[int, int]]], object]] = [
    ("private_key", SECRETS, lambda text: _pem_spans(text), None),
    # Capitals or digits on both sides: a long random string, such as base32, not a key.
    ("aws_access_key", SECRETS, re.compile(
        r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}|(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), None),
    ("github_token", SECRETS, re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}+|github_pat_[A-Za-z0-9_]{82,}+"), None),
    ("api_key", SECRETS, re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}+"), None),
    ("api_key", SECRETS, re.compile(r"sk-(?:gw|proj|ant|svcacct|admin|or)-[A-Za-z0-9_-]{20,}+"),
     lambda m: re.search("[0-9]", m[6:]) and re.search("[A-Z]", m)),  # or it is made of words: flask-ant-design-...
    ("jwt", SECRETS, lambda text: _jwt_spans(text), None),
    ("email", PII, re.compile(  # start only at the start of a run, or long runs go quadratic
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}" + _NA), None),
    # Separators: space, dash or dot. A separator then a digit may not touch the match (so a trailing
    # full stop still ends a card number, but "1234.5678..." inside a longer number doesn't start one).
    ("card_number", PII, re.compile(r"(?<!\d)(?<!\d[.-])\d(?:[ .-]?\d){12,18}(?!\d|[.-]\d)", re.ASCII), _card_ok),
    # More than one space only between groups of four, and not as part of a longer row: columns of numbers look like that too.
    ("card_number", PII, re.compile(r"(?<!\d)(?<!\d )(?<!\d  )(?<!\d   )\d{4}(?: {2,3}\d{4}){3}(?! {0,3}\d)", re.ASCII), _card_ok),
    ("aadhaar", PII, re.compile(  # double spaces only if it stands alone, as for cards
        r"(?<![\d-])(?:[2-9]\d{3}( |-|)\d{4}\1\d{4}|(?<!\d  )[2-9]\d{3}  \d{4}  \d{4}(?!  \d))(?![\d-])", re.ASCII),
     lambda m: verhoeff_ok(_digits(m))),
    ("pan", PII, re.compile(  # all upper or all lower case (people type PANs in lower case)
        _NB + r"(?:[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]|[a-z]{3}[abcfghljpt][a-z]\d{4}[a-z])" + _NA, re.ASCII), None),
    ("phone", PII, re.compile(
        r"(?<![\w+])(?:"
        r"(?:\+91[ -]?|0)?[6-9][0-9]{4}[ -]?[0-9]{5}"      # India mobile, with or without +91 / 0
        r"|\+[1-9][0-9]{0,2}(?:[ -]?[0-9]){6,13}"          # E.164, with optional separators
        r"|\([0-9]{3}\)[ -]?[0-9]{3}-[0-9]{4}"             # North American (415) 555-0132
        r")(?![\d-])"), None),
]

_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_PEM_LINE = re.compile(r"-----(BEGIN|END) (?:[A-Z0-9]+ )*PRIVATE KEY-----")


# 40 characters of base64, with nothing between them but line breaks (also escaped ones) and `> ` quoting: what an
# unfinished key has and a sentence about BEGIN lines hasn't. Every repeat has a limit, or `\\n\\n\\n...` takes quadratic time.
_KEY_TEXT = re.compile(r"(?:[A-Za-z0-9+/=](?:(?:[ \t>]{0,16}+(?:[\r\n]|\\[rn])){1,4}+[ \t>]{0,16}+)?+){40}")

_JWT_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-."
_JWT_HEAD = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{11,}+(?=\.[A-Za-z0-9_-]{8})")
_JWT_REST = re.compile(r"\.[A-Za-z0-9_-]++(?:\.[A-Za-z0-9_-]++)?+")
_JWT_TRIES = 16  # how many `eyJ` in one run of characters are looked at: each try reads the rest of the run
_JWT_END = re.compile(r"(?=[^A-Za-z0-9_.-])")  # the end of a token, not part of it


def _unfinished_key(text: str) -> tuple[int, bool] | None:
    """(start, whether key text follows) of the first private-key BEGIN that has no END after it."""
    last_end = 0
    for m in _PEM_END.finditer(text):
        last_end = m.end()
    m = _PEM_BEGIN.search(text, last_end)
    return m and (m.start(), _KEY_TEXT.search(text, m.end()) is not None)


def open_secret(text: str, begun: bool) -> tuple[str, int, re.Pattern[str]] | None:
    """(type, start, pattern of its end) of a secret that has begun in `text` and goes on after it, for streams: a private
    key without its END line, or an `eyJ` whose token reaches the end of the text. `begun`: the key's BEGIN line came before
    `text`. A BEGIN line alone is no key yet, only a mention: 40 characters of base64 have to follow somewhere."""
    text = plain(text)
    if begun and not _PEM_END.search(text):
        if m := _KEY_TEXT.search(text):
            return "private_key", m.start(), _PEM_END
    elif (key := _unfinished_key(text)) and key[1]:
        return "private_key", key[0], _PEM_END
    if (start := text.find("eyJ", len(text.rstrip(_JWT_CHARS)))) >= 0:
        return "jwt", start, _JWT_END
    return None


def rest_of_key(text: str, complete: bool) -> tuple[int, int] | None:
    """Where the key text is in `text` whose BEGIN line came before it: up to its END line, or to the end if the text is
    `complete`."""
    text = plain(text)
    end = _PEM_END.search(text)
    if end is None and not complete:
        return None
    m = _KEY_TEXT.search(text, 0, end.start() if end else len(text))
    return m and (m.start(), end.end() if end else len(text))


def key_begun(text: str, begun: bool, cut: int) -> bool:
    """Whether a private key's BEGIN line without an END is in the text up to `cut` (`begun`: or before `text`). A line that
    `cut` splits counts."""
    for m in _PEM_LINE.finditer(plain(text)):
        if m.start() < cut:
            begun = m.group(1) == "BEGIN"
    return begun


def _pem_spans(text: str) -> list[tuple[int, int]]:
    """BEGIN ... END private-key blocks, paired in one pass over each marker list."""
    ends = [(m.start(), m.end()) for m in _PEM_END.finditer(text)]
    starts = [e[0] for e in ends]
    spans, last_end = [], -1
    for m in _PEM_BEGIN.finditer(text):
        if m.start() < last_end:
            continue
        i = bisect.bisect_left(starts, m.end())
        if i == len(ends):
            break
        spans.append((m.start(), ends[i][1]))
        last_end = ends[i][1]
    return spans


def _jwt_spans(text: str) -> list[tuple[int, int]]:
    """JWTs, also after other characters of a token (`token_eyJ...`). header.payload is enough: the payload is readable
    claims, and a careless verifier accepts a token without a signature."""
    spans = []
    for m in _JWT_HEAD.finditer(text) if "eyJ" in text else ():
        start = m.start()
        for _ in range(_JWT_TRIES):
            start = text.find("eyJ", start, m.end())  # base64url of `{"`
            if start < 0:
                break
            if _jwt_header_ok(text[start:m.end()]):
                spans.append((start, _JWT_REST.match(text, m.end()).end()))
                break
            start += 1
    return spans


DETECTOR_TYPES = tuple(dict.fromkeys(t for t, *_ in _DETECTORS))


def scan(text: str) -> list[Finding]:
    """All non-overlapping secret/PII findings in `text`, sorted by position; also those written with characters that only
    look like the ASCII ones."""
    found = _scan(text)
    return found if (other := plain(text)) == text else _merge(found, _scan(other))


def _merge(found: list[Finding], more: list[Finding]) -> list[Finding]:
    """Both lists as one. Where findings overlap, the part between them belongs to the value too: `jane` with a Cyrillic a
    in it is found only from the n on in the text as it is."""
    out: list[Finding] = []
    for f in sorted([*found, *more], key=lambda f: (f.start, -f.end)):
        if out and out[-1].end > f.start:
            first = out.pop()
            typ = first if first.category == SECRETS or f.category != SECRETS else f
            f = replace(typ, start=first.start, end=max(first.end, f.end))
        out.append(f)
    return out


def _scan(text: str) -> list[Finding]:
    taken: list[Finding] = []          # kept sorted by start, non-overlapping
    starts: list[int] = []
    for typ, cat, rx, ok in _DETECTORS:
        spans = rx(text) if callable(rx) else (
            m.span() for m in rx.finditer(text) if ok is None or ok(m.group(0)))
        for s, e in spans:
            i = bisect.bisect_left(starts, s)
            if (i > 0 and taken[i - 1].end > s) or (i < len(taken) and taken[i].start < e):
                continue               # overlaps a higher-priority finding
            taken.insert(i, Finding(typ, cat, s, e))
            starts.insert(i, s)
    return taken


def scan_whole(text: str) -> list[Finding]:
    """scan() for text that is complete, plus a private key without its END line: from its BEGIN to the end of the text,
    if at least 40 characters of base64 follow. Without them it is only a mention of the BEGIN line."""
    found = scan(text)
    key = _unfinished_key(plain(text))
    return replace_from(found, "private_key", key[0], len(text)) if key and key[1] else found


def replace_from(found: list[Finding], typ: str, start: int, end: int) -> list[Finding]:
    """`found` with one secret from `start` to `end` instead of everything that overlaps it, which it covers too."""
    inside = [f for f in found if f.end > start and f.start < end]
    whole = Finding(typ, SECRETS, min([start, *(f.start for f in inside)]), max([end, *(f.end for f in inside)]))
    return [f for f in found if f.end <= start] + [whole] + [f for f in found if f.start >= end]


class Numbering:
    """The placeholders given out so far: `[TYPE_n]`, the same one for the same value."""

    def __init__(self) -> None:
        self._given: dict[tuple[str, str], str] = {}
        self._counts: Counter[str] = Counter()

    def placeholder(self, typ: str, value: str) -> str:
        if (typ, value) not in self._given:
            self._counts[typ] += 1
            self._given[typ, value] = f"[{typ.upper()}_{self._counts[typ]}]"
        return self._given[typ, value]


def redact(text: str, findings: list[Finding], numbering: Numbering | None = None) -> str:
    """Replace findings with placeholders. Pass one `numbering` for a whole request, so that the same value has the same
    placeholder in all of it."""
    return redact_parts([text], findings, numbering)[0]


def redact_parts(texts: list[str], findings: list[Finding], numbering: Numbering | None = None) -> list[str]:
    """redact() for a text in parts. Findings count from the start of the first part; each part that holds a piece of one
    gets its placeholder."""
    numbering = numbering or Numbering()
    whole, borders = "".join(texts), list(accumulate(map(len, texts), initial=0))
    out: list[list[str]] = [[] for _ in texts]
    done = borders[:-1]                               # per part: how far it has been copied
    for f in sorted(findings, key=lambda f: f.start):
        placeholder = numbering.placeholder(f.type, whole[f.start:f.end])
        i = bisect.bisect_right(borders, f.start) - 1
        while i < len(texts) and borders[i] < f.end:
            if texts[i]:
                out[i] += [whole[done[i]:max(f.start, borders[i])], placeholder]
                done[i] = min(f.end, borders[i + 1])
            i += 1
    return ["".join(o) + whole[d:e] for o, d, e in zip(out, done, borders[1:])]


def scan_parts(texts: list[str]) -> list[Finding]:
    """scan_whole() for a text in parts, such as a message's. Each part is read on its own, and then all of them as one
    text for what crosses a border. Positions count from the start of the first part."""
    borders = list(accumulate(map(len, texts), initial=0))
    found = [replace(f, start=f.start + at, end=f.end + at) for t, at in zip(texts, borders) for f in scan_whole(t)]
    if len(texts) < 2:
        return found
    starts = [f.start for f in found]
    gone, crossing = set(), []
    for f in scan_whole("".join(texts)):
        if bisect.bisect_right(borders, f.start) == bisect.bisect_right(borders, f.end - 1):
            continue                                  # inside one part: found there, or an effect of joining
        i = bisect.bisect_left(starts, f.start)
        i -= i > 0 and found[i - 1].end > f.start
        overlapped = []
        while i < len(found) and found[i].start < f.end:
            overlapped.append(i)
            i += 1
        if overlapped:
            if f.category != SECRETS:
                continue                              # "mail" + "a@b.io" isn't a longer address
            gone.update(overlapped)                   # half a secret was found: take all of it
            f = replace(f, start=min(f.start, found[overlapped[0]].start), end=max(f.end, found[overlapped[-1]].end))
        if crossing and crossing[-1].end > f.start:
            f = replace(crossing.pop(), end=f.end)
        crossing.append(f)
    return sorted([f for i, f in enumerate(found) if i not in gone] + crossing, key=lambda f: f.start)


def scan_disguised(texts: list[str]) -> tuple[list[Finding], list[Finding]]:
    """scan_parts(), and what is found only once the characters that aren't shown are removed. The second list has the whole
    part that holds such a value, because positions in the text without them aren't positions in the text."""
    found = scan_parts(texts)
    shown = [visible(t) for t in texts]
    if shown == texts:
        return found, []
    whole, shown_whole = "".join(texts), "".join(shown)
    # Compared by value and number, not only by type: next to a plain copy, a disguised one is still one too many.
    known = Counter((f.type, plain(visible(whole[f.start:f.end]))) for f in found)
    borders, shown_borders = (list(accumulate(map(len, t), initial=0)) for t in (texts, shown))
    hidden = {}
    for f in scan_parts(shown):
        value = (f.type, plain(shown_whole[f.start:f.end]))
        if known[value]:
            known[value] -= 1
            continue
        first, last = (bisect.bisect_right(shown_borders, at) - 1 for at in (f.start, f.end - 1))
        for i in range(first, last + 1):
            if texts[i] and (i not in hidden or f.category == SECRETS != hidden[i].category):
                hidden[i] = replace(f, start=borders[i], end=borders[i + 1])
    kept = []
    for f in found:  # without the pieces of a disguised value that were found on their own
        value, part = (f.type, plain(visible(whole[f.start:f.end]))), bisect.bisect_right(borders, f.start) - 1
        if part in hidden and known[value]:
            known[value] -= 1
        else:
            kept.append(f)
    return kept, [hidden[i] for i in sorted(hidden)]


def outermost(findings: list[Finding]) -> list[Finding]:
    """Without those inside another: a part with a disguised value in it is replaced as a whole."""
    out: list[Finding] = []
    for f in sorted(findings, key=lambda f: (f.start, -f.end)):
        if not out or f.start >= out[-1].end:
            out.append(f)
    return out


def has_findings(text: str) -> bool:
    """Whether scan_disguised([text]) finds anything."""
    return bool(scan_whole(text)) or (shown := visible(text)) != text and bool(scan_whole(shown))
