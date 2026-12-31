import base64
import json
import time

import pytest

from gateway.detectors import (Numbering, PII, SECRETS, Finding, _VERHOEFF_D, _VERHOEFF_P, luhn_ok, redact, scan, scan_disguised,
                               scan_whole, verhoeff_ok)


def verhoeff_digit(body: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(body)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str([0, 4, 3, 2, 1, 5, 6, 7, 8, 9][c])  # Verhoeff inverse table


def luhn_digit(body: str) -> str:
    return next(str(d) for d in range(10) if luhn_ok(body + str(d)))


AADHAAR = "23456789012"[:11]
AADHAAR = AADHAAR + verhoeff_digit(AADHAAR)
RUPAY = "608001234567890"
RUPAY = RUPAY + luhn_digit(RUPAY)
JWT = ".".join(base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=")
               for p in ({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890"})) + ".c2lnbmF0dXJlLWJ5dGVz"


def types(text):
    return [f.type for f in scan(text)]


def test_checksum_helpers():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert verhoeff_ok(AADHAAR) and not verhoeff_ok(AADHAAR[:-1] + str((int(AADHAAR[-1]) + 1) % 10))
    assert verhoeff_ok("2363")  # textbook example: 236 + check digit 3


@pytest.mark.parametrize("text,expected", [
    ("mail priya.k+test@example.co.in today", "email"),
    ("card 4111 1111 1111 1111 exp 12/29", "card_number"),
    ("mc 5555-5555-5555-4444", "card_number"),
    ("amex 378282246310005", "card_number"),
    (f"rupay {RUPAY}", "card_number"),
    (f"aadhaar {AADHAAR}", "aadhaar"),
    (f"aadhaar {AADHAAR[:4]} {AADHAAR[4:8]} {AADHAAR[8:]}", "aadhaar"),
    ("PAN ABCPE1234F", "pan"),
    ("call +91 98765 43210", "phone"),
    ("call 09876543210", "phone"),
    ("call 9876543210", "phone"),
    ("US office (415) 555-0132", "phone"),
    ("card 4111.1111.1111.1111.", "card_number"),            # dots, and a full stop after it
    (f"aadhaar {AADHAAR[:4]}  {AADHAAR[4:8]}  {AADHAAR[8:]}", "aadhaar"),
    ("pan abcpe1234f", "pan"),
    ("US +1 415 555 0132", "phone"),
    ("key AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
    ("token ghp_" + "a1B2" * 9, "github_token"),
    ("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwx", "api_key"),
    ("gateway key sk-gw-demo-local-only-do-not-use-in-shared-clusters", "api_key"),
    (f"Authorization: Bearer {JWT}", "jwt"),
    (f"unsigned {JWT.rsplit('.', 1)[0]}", "jwt"),             # header.payload, with or without the last dot
    (f"unsigned {JWT.rsplit('.', 1)[0]}.", "jwt"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "private_key"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----", "private_key"),
])
def test_detects(text, expected):
    assert types(text) == [expected]


@pytest.mark.parametrize("text", [
    "order 4111111111111112 shipped",                # fails Luhn
    "id 1234567812345670",                           # passes Luhn, no card issuer starts with 1
    f"ref {AADHAAR[:-1]}{(int(AADHAAR[-1]) + 1) % 10}",  # fails Verhoeff
    "ref 123456789012",                              # Aadhaar never starts with 0 or 1
    "ts 1734672000 and 1734672000123",               # unix timestamps
    "build 2026-12-20T06:15:55Z",
    "PAN ABCDE1234F",                                # 4th letter D isn't a holder type
    "AKIAIOSFODNN7EXAMPL",                           # one char short
    "ghp_short",
    "sk-short",
    "eyJhbGciOi.eyJzdWIiOi.c2ln",                    # too short to be a JWT
    JWT.split(".")[0],                               # a header alone
    "eyJub3RqcyBvbiBhbGc.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl",  # header isn't JSON with "alg"
    "version 1.2.3, port 8080, 12345 users",
    "user@localhost",                                # no TLD
    "price 98765 rupees",
    "pi is 3.14159265358979323846",                  # dotted card pattern must not start inside a number
    "hosts 192.168.100.200 and 10.0.0.1",
    "pan AbcPe1234f",                                # mixed case: not a PAN as typed by people
    "4111.1111.1111.11112",                          # 17 digits with a dot tail
])
def test_ignores(text):
    assert types(text) == []


def test_word_boundaries():
    assert types("xABCPE1234F") == types("a_9876543210") == types("ABCPE1234F_old") == []  # personal data keeps them
    assert types("41111111111111110") == []          # 17 digits, Luhn fails as a whole


AWS, GITHUB, KEY = "AKIAIOSFODNN7EXAMPLE", "ghp_" + "a1B2" * 9, "sk-gw-" + "a1B2" * 10


@pytest.mark.parametrize("text,value,typ", [
    *((f"{pre}{v}{post}", v, t) for v, t in ((AWS, "aws_access_key"), (JWT, "jwt"), (KEY, "api_key"), (GITHUB, "github_token"))
      for pre, post in (("x", ""), ("key_", ""), ("my-", ""), ("9", " "), ("x", "."))),
    (f"KEY{AWS}", AWS, "aws_access_key"), (f"{AWS}OLD", AWS, "aws_access_key"), (f"x{AWS}y", AWS, "aws_access_key"),
    (f"task-{KEY}_old", f"{KEY}_old", "api_key"),              # what follows could be more of the key
    (f"ghs_123_{JWT}", JWT, "jwt"), (f"eyJeyJ{JWT}", JWT, "jwt"), (f"{'a' * 20}.{JWT}", JWT, "jwt"),
])
def test_glued_secrets(text, value, typ):
    assert [(f.type, text[f.start:f.end]) for f in scan(text)] == [(typ, value)]


@pytest.mark.parametrize("text", [
    f"KEY{AWS}OLD",                                            # capitals on both sides: like base32
    "my-sk-" + "a1B2" * 10,                                    # an sk- key of no known kind needs a word boundary
    "task-management-system-for-teams-V2", "flask-ant-design-system-components", "risk-or-cost-estimate-for-2026-q1",
    f"x{JWT.split('.')[0]}", "x.y.eyJhbGciOi.eyJzdWIiOi.c2ln",
])
def test_glued_look_alikes(text):
    assert types(text) == []


def test_overlaps_resolved_by_priority_and_sorted():
    text = f"key=sk-abcdefghijklmnopqrstu email a@b.io card 4111111111111111 aadhaar {AADHAAR}"
    fs = scan(text)
    assert [f.type for f in fs] == ["api_key", "email", "card_number", "aadhaar"]
    assert [f.category for f in fs] == [SECRETS, PII, PII, PII]
    assert all(a.end <= b.start for a, b in zip(fs, fs[1:]))


def test_redact_numbers_same_value_consistently_across_calls():
    numbering = Numbering()
    a = "mail a@b.io and c@d.io, again a@b.io"
    b = "from c@d.io: card 4111111111111111"
    ra = redact(a, scan(a), numbering)
    rb = redact(b, scan(b), numbering)
    assert ra == "mail [EMAIL_1] and [EMAIL_2], again [EMAIL_1]"
    assert rb == "from [EMAIL_2]: card [CARD_NUMBER_1]"


def test_redact_without_findings_is_identity():
    assert redact("nothing here", []) == "nothing here"
    assert redact("x", [Finding("email", PII, 0, 1)]) == "[EMAIL_1]"


def test_scan_is_fast_on_large_benign_text():
    import time
    text = ("The quick brown fox, version 1.2.3, order 12345, at 2026-12-20. " * 2000)  # ~130 KB
    t = time.perf_counter()
    assert scan(text) == []
    assert time.perf_counter() - t < 1.0


NESTED = base64.urlsafe_b64encode(b'{"alg":' + b"[" * 75_000).decode().rstrip("=") + ".aaaaaaaa"
_B, _E = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"


LINE = "MIIEow" * 7  # 42 characters


@pytest.mark.parametrize("body,is_key", [
    ("\n" + LINE, True), ("\\n" + LINE, True), ("\r\n> " + LINE, True), (LINE, True),
    ("\n" + "MIIEowIB\n" * 5, True), ("\\n" + "MIIEowIB\\n" * 5, True), ("\r\n> " + "MIIEowIB\r\n> " * 5, True),
    ("\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n" + LINE, True),
    ("\n" + LINE[:39], False), ("", False), ("\n...", False), (" is the first line, and the rest of the file is base64", False),
    ("\nWhat comes after it?\n\nAnd which tool writes it that way?", False),
])
def test_unfinished_key_needs_key_text(body, is_key):
    text = "a@b.io " + _B + body
    want = [("email", 0, 6)] + ([("private_key", 7, len(text))] if is_key else [])
    assert [(f.type, f.start, f.end) for f in scan_whole(text)] == want
    assert types(text) == ["email"]                   # scan() itself knows whole keys only


def test_unfinished_key_runs_from_the_first_begin_without_an_end():
    done = f"{_B}\n{LINE}\n{_E}"
    text = f"{done} and {_B}\n{LINE}\n{_B}\n{LINE} a@b.io"
    assert [(f.type, f.start, f.end) for f in scan_whole(text)] == [
        ("private_key", 0, len(done)), ("private_key", len(done) + 5, len(text))]


def test_secret_that_runs_into_an_unfinished_key_goes_with_it():
    text = "k sk-" + "a" * 30 + _B + "\n" + LINE
    assert redact(text, scan_whole(text)) == "k [PRIVATE_KEY_1]"


@pytest.mark.parametrize("body", ["a " * 50_000, "a" * 39 + "\n" * 100_000 + "!", ("a" * 39 + " ") * 2_500,
                                  "a" + " " * 100_000, "\\n" * 50_000, "> " * 50_000, _B * 3_000],
                         ids=["words", "line-breaks", "just-short", "spaces", "escapes", "quotes", "begins"])
def test_search_for_key_text_stays_linear(body):
    import time
    t = time.perf_counter()
    scan_whole(_B + body)
    assert time.perf_counter() - t < 0.5


@pytest.mark.parametrize("text", [
    "a." * 50_000, "+1" * 50_000, "a-" * 50_000,      # long runs of email local-part characters
    "sk-" * 33_000,                                   # chained key prefixes
    _B * 3_000, _B * 3_000 + _E, _E * 3_000 + _B,     # unmatched private-key markers
    "a@b.io " * 15_000,                               # thousands of real findings (overlap checks)
    "1 " * 50_000, "x" * 99_999 + "@",
    "eyJ" * 33_000, "eyJaaaaaaaa." * 8_000, "eyJ" + "a" * 50_000 + "." + "a" * 50_000 + "+",
    "sk-gw-" * 16_000, "AKIA" * 25_000, "ghp_" * 25_000, "github_pat_" * 9_000, "eyJhbGciOjF9" * 8_000 + ".aaaaaaaa",
    JWT.split(".")[0] + ".-" * 50_000, NESTED,        # NESTED: its header is too deep for the JSON parser
], ids=["dots", "plus", "dash", "sk-chain", "begins", "begins-end", "ends-first", "many-findings",
        "spaced-digits", "tail-at", "jwt-starts", "jwt-chain", "jwt-long", "sk-gw-chain", "aws-chain", "ghp-chain", "pat-chain",
        "jwt-heads", "jwt-dots", "jwt-nested"])
def test_scan_stays_linear_on_adversarial_input(text):
    """Regression guard: each of these took 1-3 s per 100 KB before the patterns were fixed."""
    import time
    t = time.perf_counter()
    scan(text)
    assert time.perf_counter() - t < 0.5


def test_many_different_values_are_numbered_in_linear_time():
    text = " ".join(f"u{i}@b.io" for i in range(40_000))
    t = time.perf_counter()
    out = redact(text, scan(text))
    assert time.perf_counter() - t < 2 and out.startswith("[EMAIL_1] [EMAIL_2] ") and out.endswith(" [EMAIL_40000]")


# ---------------------------------------------------------------- disguised characters

ZW, NBSP = "\u200b", "\u00a0"
CARD = "4111 1111 1111 1111"


@pytest.mark.parametrize("text,value,typ", [
    (f"see {CARD.replace(' ', NBSP)} ok", CARD.replace(" ", NBSP), "card_number"),
    (f"see {CARD.replace(' ', '  ')} ok", CARD.replace(" ", "  "), "card_number"),
    ("see \uff14\uff11\uff11\uff11" + "1" * 12, "\uff14\uff11\uff11\uff11" + "1" * 12, "card_number"),
    (f"key \u0410{AWS[1:]}.", "\u0410" + AWS[1:], "aws_access_key"),
    ("mail j\u0430ne@b.io", "j\u0430ne@b.io", "email"),                  # the end of it is an address on its own
    ("k sk-" + "a" * 25 + "\u0430" + "b" * 9, "sk-" + "a" * 25 + "\u0430" + "b" * 9, "api_key"),
    ("\u043d\u043e\u043c\u0435\u0440ABCPE1234F", "ABCPE1234F", "pan"),  # no word boundary once the last letter is a Latin p
    ("call \u096f\u096e\u096d\u096c\u096b \u096a\u0969\u0968\u0967\u0966", "\u096f\u096e\u096d\u096c\u096b \u096a\u0969\u0968\u0967\u0966", "phone"),
])
def test_same_length_disguises_are_found_where_they_are(text, value, typ):
    assert [(f.type, text[f.start:f.end]) for f in scan(text)] == [(typ, value)]


@pytest.mark.parametrize("text", ["1  2  3  4111  1111  1111  1111", "4111  1111  1111  1111  2", "411  11111  1111  1111", "4111    1111    1111    1111"])
def test_double_spaces_only_in_groups_of_four_that_stand_alone(text):
    assert types(text) == []


@pytest.mark.parametrize("texts,found,hidden", [
    ([f"see {AWS[:5]}{ZW}{AWS[5:]}"], [], [("aws_access_key", 0)]),
    (["hi ", f"a@b.io {AWS[:5]}{ZW}{AWS[5:]}", " bye"], ["a@b.io"], [("aws_access_key", 1)]),
    ([f"{AWS} and {AWS[:5]}{ZW}{AWS[5:]}"], [AWS], [("aws_access_key", 0)]),           # one of them is still there
    (["sk-" + "a" * 25 + ZW + "b" * 9], [], [("api_key", 0)]),                         # found in part, but the rest is part of it
    ([f"x {AWS[:5]}{ZW}", f"{AWS[5:]} y"], [], [("aws_access_key", 0), ("aws_access_key", 1)]),
    ([f"{ZW}a@b.io{ZW}"], ["a@b.io"], []), ([f"{ZW}hi{ZW}"], [], []), ([f"\u200e+91 98765 43210\u200e"], ["+91 98765 43210"], []),
])
def test_values_with_invisible_characters(texts, found, hidden):
    kept, whole_parts = scan_disguised(texts)
    text, borders = "".join(texts), [sum(map(len, texts[:i])) for i in range(len(texts))]
    assert [text[f.start:f.end] for f in kept] == found
    assert [(f.type, borders.index(f.start)) for f in whole_parts] == hidden
    assert all(f.end - f.start == len(texts[borders.index(f.start)]) for f in whole_parts)


@pytest.mark.parametrize("text", [
    "\u0430" * 100_000, "\uff11" * 100_000, f"1{ZW}" * 50_000, ZW * 100_000, f"a@b.io{ZW} " * 12_000, f"a{ZW}@b.io " * 12_000,
    "\u0430@b.io " * 15_000, "4111  " * 17_000, "  ".join(["41111"] * 14_000), "\uff0d" * 100_000, f"{AWS[:5]}{ZW}{AWS[5:]} " * 4_500,
], ids=["cyrillic", "wide-digits", "zero-width-digits", "zero-width", "clean", "hidden", "merged", "groups", "columns", "dashes", "keys"])
def test_disguises_stay_linear(text):
    t = time.perf_counter()
    scan_disguised([text])
    assert time.perf_counter() - t < 0.5
