"""Characters that look like others or like nothing at all, as in `4111\\u00a01111...` or an AWS key with a Cyrillic A.

  - plain(text): full-width, mathematical and other variants of ASCII characters, digits of other scripts, no-break and
    other spaces, dashes, and the Cyrillic, Greek and Armenian letters that look like Latin ones, each replaced by the ASCII
    character. The length stays the same, so a position in the result is the position in the text.
  - visible(text): without characters that aren't shown, such as zero-width spaces and soft hyphens. Positions change.

Both are for finding things only. What is sent on is never normalized: it would damage Russian, Greek or Persian text.
"""
from __future__ import annotations

import re
import unicodedata

_LOOK_ALIKES = dict(zip(
    "асеорхуіјѕһԁԛԝӏАВСЕНІЈКМОРЅТХУҮԌ" "ονιαρυκϲϳΑΒΕΖΗΙΚΜΝΟΡΤΥΧ" "օոսցհ" "ıɡɑ",
    "aceopxyijshdqwlABCEHIJKMOPSTXYYG" "oviapukcjABEZHIKMNOPTYX" "onugh" "iga", strict=True))
_DASHES = dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-")


def _ascii_variants() -> dict[int, str]:
    """Every character up to U+1FFFF that stands for one ASCII character, by Unicode's own tables."""
    table = {}
    for code in range(0x80, 0x20000):
        c = chr(code)
        digit = unicodedata.decimal(c, None)
        plain = str(digit) if digit is not None else unicodedata.normalize("NFKC", c)
        if len(plain) == 1 and " " <= plain <= "~":
            table[code] = plain
    return table


_PLAIN = {**_ascii_variants(), **{ord(c): a for c, a in {**_LOOK_ALIKES, **_DASHES}.items()}}

# Format characters (Unicode category Cf), variation selectors, blank fillers, and control characters except tab and line
# breaks. Not accents that are characters of their own: text from macOS has them in ordinary names.
_INVISIBLE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2"
                        "\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0"
                        "\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
                        "\U0001d173-\U0001d17a\U000e0000-\U000e0fff]+")


def plain(text: str) -> str:
    return text if text.isascii() else text.translate(_PLAIN)


def visible(text: str) -> str:
    return _INVISIBLE.sub("", text)
