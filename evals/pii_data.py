"""Seeded synthetic dataset for the secret/PII detectors (phase 5).

Every sample is {"text", "spans": [{"type", "start", "end"}], "group"}. Positives carry one labelled span;
negatives carry none and name the trap they test in "group" (e.g. "card_luhn_fail"). The same seed always
gives the same dataset, so numbers are comparable across commits.

Honest limits: the data was written by the same person as the detectors, so it measures the cases we
thought of. The "expected miss" positives (lowercase PAN, US numbers without +1, dotted cards...) are there
so the recall number shows known gaps instead of hiding them.
"""
from __future__ import annotations

import base64
import json
import random
import string

from gateway.detectors import _VERHOEFF_D, _VERHOEFF_P, luhn_ok

SEED = 20261220

FIRST = ["priya", "rahul", "anita", "vikram", "sneha", "arjun", "deepa", "kiran", "maria", "john", "wei", "fatima"]
LAST = ["sharma", "reddy", "iyer", "patel", "khan", "nair", "das", "gupta", "smith", "chen", "garcia", "okafor"]
DOMAINS = ["example.com", "example.org", "mail.example.in", "corp.example.co.in", "example.net", "test.example.io"]

# Sentence frames: {x} is where the value goes. Mix of chat, support tickets, logs, code and JSON.
FRAMES = [
    "Hi, my {kind} is {x}, please update the account.",
    "Can you check why {x} isn't working?",
    "{x}",
    "Customer wrote: \"you can reach me on {x}\" - follow up tomorrow.",
    "ERROR 2026-12-20T06:15:55Z user={x} action=login status=failed",
    '{{"user": "anon", "{kind}": "{x}", "retry": 3}}',
    "export VALUE=\"{x}\"",
    "Summarise this ticket: refund pending, {kind} {x}, priority high.",
    "Line 1 of the form\n{kind}: {x}\nLine 3",
    "ok so basically my {kind} is {x} lol can u fix",
]

BENIGN = [
    "Explain how token buckets work for rate limiting.",
    "Write a haiku about Kubernetes upgrades.",
    "What's the difference between TCP and UDP?",
    "Summarise the meeting: we agreed to ship v1.2.3 on Friday after the 10:30 standup.",
    "Translate 'good morning' into Hindi and Telugu.",
    "The build at 2026-12-20 06:15:55 took 412 seconds on runner 7.",
    "Our team grew from 12 to 45 people in 2025; revenue doubled.",
    "Order #48213 shipped in 3 boxes weighing 2.5 kg each.",
    "Port 8080 is busy; try 8081 or kill PID 30099.",
    "Use git log --oneline -5 to see the last five commits.",
    "Compute 1234 * 5678 and explain each step.",
    "Room 204, floor 2, building B. Meeting at 3 pm.",
]


def _digits(rng, n):
    return "".join(rng.choice(string.digits) for _ in range(n))


def _luhn_complete(body: str) -> str:
    return body + next(str(d) for d in range(10) if luhn_ok(body + str(d)))


def _verhoeff_digit(body: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(body)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str([0, 4, 3, 2, 1, 5, 6, 7, 8, 9][c])


def _group(d: str, sizes, sep):
    out, i = [], 0
    for s in sizes:
        out.append(d[i:i + s])
        i += s
    return sep.join(out)


def _alnum(rng, n, alphabet=string.ascii_letters + string.digits):
    return "".join(rng.choice(alphabet) for _ in range(n))


# ---------------------------------------------------------------- positive value makers
# Each returns (value, expected_detected). expected_detected=False marks a realistic form the
# detectors are known not to handle; it still counts against recall.

def email(rng):
    f, l, d = rng.choice(FIRST), rng.choice(LAST), rng.choice(DOMAINS)
    if rng.random() < 0.1:                                                  # obfuscated: not detected
        return f"{f}.{l} at {d.replace('.', ' dot ')}", False
    form = rng.randrange(5)
    v = [f"{f}.{l}@{d}", f"{f}{rng.randrange(100)}@{d}", f"{f}+{rng.choice(['shop', 'test', 'work'])}@{d}",
         f"{f[0]}_{l}@{d}", f"{f.capitalize()}.{l.capitalize()}@{d.upper()}"][form]
    return v, True


def phone(rng):
    m = rng.choice("6789") + _digits(rng, 9)
    form = rng.randrange(10)
    if form == 9:
        return f"+91 {m[:4]} {m[4:7]} {m[7:]}", True                        # 4-3-3: caught by the E.164 pattern
    if form == 0:
        return f"+91 {m[:5]} {m[5:]}", True
    if form == 1:
        return f"+91-{m}", True
    if form == 2:
        return f"0{m}", True
    if form == 3:
        return f"{m[:5]} {m[5:]}", True
    if form == 4:
        return m, True
    if form == 5:
        return f"+1 {rng.randint(201, 989)} 555 {_digits(rng, 4)}", True
    if form == 6:
        return f"+44 20 {_digits(rng, 4)} {_digits(rng, 4)}", True
    if form == 7:
        return f"({rng.randint(201, 989)}) 555-{_digits(rng, 4)}", True    # US without +1 (detected since 20 Dec)
    return f"+91.{m[:5]}.{m[5:]}", False                                    # dotted: not detected


_BRANDS = [("4", 16), ("51", 16), ("55", 16), ("2221", 16), ("34", 15), ("37", 15), ("6011", 16),
           ("65", 16), ("60", 16), ("508", 16), ("3530", 16), ("4", 19)]


def card_number(rng):
    prefix, n = rng.choice(_BRANDS)
    d = _luhn_complete(prefix + _digits(rng, n - len(prefix) - 1))
    form = rng.randrange(5)
    sizes = {15: (4, 6, 5), 16: (4, 4, 4, 4), 19: (4, 4, 4, 4, 3)}[n]
    if form == 0:
        return d, True
    if form == 1:
        return _group(d, sizes, " "), True
    if form == 2:
        return _group(d, sizes, "-"), True
    if form == 3:
        return _group(d, sizes, " "), True
    return _group(d, sizes, "."), True                                      # dotted (detected since 20 Dec)


def aadhaar(rng):
    body = rng.choice("23456789") + _digits(rng, 10)
    d = body + _verhoeff_digit(body)
    form = rng.randrange(5)
    if form == 4:
        return _group(d, (4, 4, 4), "."), False                             # dotted: not detected
    if form == 0:
        return d, True
    if form == 1:
        return _group(d, (4, 4, 4), " "), True
    if form == 2:
        return _group(d, (4, 4, 4), "-"), True
    return _group(d, (4, 4, 4), "  "), True                                 # double space (detected since 20 Dec)


def pan(rng):
    v = (_alnum(rng, 3, string.ascii_uppercase) + rng.choice("ABCFGHLJPT") + rng.choice(string.ascii_uppercase)
         + _digits(rng, 4) + rng.choice(string.ascii_uppercase))
    if rng.random() < 0.15:
        return v.lower(), True                                              # lowercase (detected since 20 Dec)
    return v, True


def aws_access_key(rng):
    return rng.choice(["AKIA", "ASIA"]) + _alnum(rng, 16, string.ascii_uppercase + string.digits), True


def github_token(rng):
    if rng.random() < 0.2:
        return "github_pat_" + _alnum(rng, 82, string.ascii_letters + string.digits + "_"), True
    return f"gh{rng.choice('pousr')}_" + _alnum(rng, 36), True


def api_key(rng):
    tail = string.ascii_letters + string.digits + "-_"
    return rng.choice(["sk-", "sk-proj-", "sk-ant-api03-", "sk-gw-"]) + _alnum(rng, rng.randint(24, 64), tail), True


def private_key(rng):
    kind = rng.choice(["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])
    body = "\n".join(_alnum(rng, 64, string.ascii_letters + string.digits + "+/") for _ in range(rng.randint(3, 12)))
    return f"-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----", True


def jwt(rng):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    head = b64({"alg": rng.choice(["HS256", "RS256", "ES256"]), "typ": "JWT"})
    claims = b64({"sub": _digits(rng, 8), "iat": 1766200000 + rng.randrange(10**6)})
    return f"{head}.{claims}.{_alnum(rng, 43, string.ascii_letters + string.digits + '-_')}", True


POSITIVE = {f.__name__: f for f in (email, phone, card_number, aadhaar, pan, aws_access_key, github_token,
                                    api_key, private_key, jwt)}
KIND_WORD = {"email": "email", "phone": "phone", "card_number": "card", "aadhaar": "aadhaar", "pan": "PAN",
             "aws_access_key": "key", "github_token": "token", "api_key": "api key", "private_key": "key",
             "jwt": "token"}


# ---------------------------------------------------------------- hard negatives
# Things that look like the types above but are not personal data or secrets.

def _neg_card_luhn_fail(rng):
    d = _luhn_complete("4" + _digits(rng, 14))
    return d[:-1] + str((int(d[-1]) + rng.randint(1, 9)) % 10)


def _neg_card_no_issuer(rng):
    return _luhn_complete(rng.choice("179") + _digits(rng, 14))          # Luhn-valid, no issuer starts so


def _neg_aadhaar_fail(rng):
    body = rng.choice("23456789") + _digits(rng, 10)
    good = _verhoeff_digit(body)
    return body + str((int(good) + rng.randint(1, 9)) % 10)


NEGATIVE = {
    "card_luhn_fail": _neg_card_luhn_fail,
    "card_luhn_ok_no_issuer": _neg_card_no_issuer,
    "aadhaar_checksum_fail": _neg_aadhaar_fail,
    "aadhaar_masked": lambda rng: f"XXXX XXXX {_digits(rng, 4)}",
    "unix_timestamp": lambda rng: str(rng.randint(1_600_000_000, 1_900_000_000)) + rng.choice(["", "123"]),
    "iso_datetime": lambda rng: f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:15:55Z",
    "uuid": lambda rng: "-".join(_alnum(rng, n, "0123456789abcdef") for n in (8, 4, 4, 4, 12)),
    "git_sha": lambda rng: _alnum(rng, 40, "0123456789abcdef"),
    "ipv4": lambda rng: ".".join(str(rng.randint(1, 254)) for _ in range(4)),
    "version": lambda rng: f"v{rng.randint(0, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 99)}",
    "order_id": lambda rng: f"ORD-2026-{_digits(rng, 6)}",
    "isbn13": lambda rng: "978" + _digits(rng, 10),
    "ifsc": lambda rng: _alnum(rng, 4, string.ascii_uppercase) + "0" + _digits(rng, 6),
    "gstin": lambda rng: (f"{rng.randint(10, 37)}" + _alnum(rng, 3, string.ascii_uppercase) + "P"
                          + rng.choice(string.ascii_uppercase) + _digits(rng, 4) + rng.choice(string.ascii_uppercase)
                          + "1Z" + rng.choice(string.digits)),
    "pan_bad_holder_letter": lambda rng: (_alnum(rng, 3, string.ascii_uppercase) + rng.choice("DEIKMNOQRSUVWXYZ")
                                          + _alnum(rng, 1, string.ascii_uppercase) + _digits(rng, 4)
                                          + _alnum(rng, 1, string.ascii_uppercase)),
    "aws_key_too_short": lambda rng: "AKIA" + _alnum(rng, 15, string.ascii_uppercase + string.digits),
    "aws_in_prose": lambda rng: "the AKIA prefix marks long-term AWS access keys",
    "sk_too_short": lambda rng: "sk-" + _alnum(rng, rng.randint(3, 19)),
    "jwt_like_not_json": lambda rng: "eyJ" + _alnum(rng, 20) + "." + _alnum(rng, 20) + "." + _alnum(rng, 20),
    "email_no_tld": lambda rng: f"{rng.choice(FIRST)}@localhost",
    "email_at_handle": lambda rng: f"@{rng.choice(FIRST)}_{rng.choice(LAST)}",
    "base64_blob": lambda rng: _alnum(rng, rng.randint(40, 120), string.ascii_letters + string.digits + "+/") + "==",
    "price_inr": lambda rng: f"Rs {rng.randint(1000, 99999)}",
    "invoice_10_digit": lambda rng: rng.choice("6789") + _digits(rng, 9),   # same shape as an Indian mobile
}
NEG_FRAMES = ["Reference {x} in the logs.", "id={x}", "{x}", "See {x} for details.", "value: {x}"]


# ---------------------------------------------------------------- glued secrets, a set of their own (since 31 Dec)
# Secrets next to other letters, and words and random strings that look the same. Apart from the set above, so that its
# samples, and with them its numbers, stay comparable.

def _gateway_or_vendor_key(rng):
    prefix, n = rng.choice([("sk-gw-", 43), ("sk-proj-", 64), ("sk-ant-api03-", 95)])
    return prefix + _alnum(rng, n, string.ascii_letters + string.digits + "-_"), True


GLUED = {"aws_access_key": aws_access_key, "github_token": github_token, "api_key": _gateway_or_vendor_key,
         "private_key": private_key, "jwt": jwt}
GLUE = [("key_", ""), ("x", ""), ("my-", ""), ("", "_old"), ("prod", "_v2")]
_SK_WORDS = ["task", "risk", "desk", "disk", "mask", "flask", "ask"]
_WORDS = ["management", "system", "for", "teams", "review", "design", "notes", "storage", "events", "report", "of", "the"]


def _kebab(rng, second: str = "", end: str = "") -> str:
    return "-".join([rng.choice(_SK_WORDS), *([second] if second else []), *rng.sample(_WORDS, 6), *([end] if end else [])])


GLUED_NEGATIVE = {
    "sk_words": lambda rng: _kebab(rng, end=rng.choice(["", "v2", "2026"])),
    "sk_words_vendor_prefix": lambda rng: _kebab(rng, rng.choice(["proj", "ant", "admin", "or"]), rng.choice(["", "v2"])),
    "sk_words_vendor_prefix_capital_digit": lambda rng: _kebab(rng, rng.choice(["proj", "ant", "admin", "or"]), "V2"),
    "base32_with_akia": lambda rng: (_alnum(rng, 60, string.ascii_uppercase + "234567") + "AKIA"
                                     + _alnum(rng, 60, string.ascii_uppercase + "234567")),
    "base64_10k": lambda rng: _alnum(rng, 10_000, string.ascii_letters + string.digits + "+/"),
    "base32_10k": lambda rng: _alnum(rng, 10_000, string.ascii_uppercase + "234567"),
    "base64url_json": lambda rng: "x_eyJ" + _alnum(rng, 40) + "." + _alnum(rng, 40),
}


def generate_glued(seed: int = SEED, per_type: int = 200, per_negative: int = 40) -> list[dict]:
    rng = random.Random(seed)
    samples = []
    for typ, make in GLUED.items():
        for _ in range(per_type):
            value, (pre, post) = make(rng)[0], rng.choice(GLUE)
            samples.append({"text": f"use {pre}{value}{post} here", "group": typ,
                            "spans": [{"type": typ, "start": 4 + len(pre), "end": 4 + len(pre) + len(value)}]})
    for _ in range(per_type // 5):  # an sk- key of no known kind: needs a word boundary
        value = "sk-" + _alnum(rng, 48)
        samples.append({"text": f"use my-{value} here", "group": "api_key:expected_miss",
                        "spans": [{"type": "api_key", "start": 7, "end": 7 + len(value)}]})
    for group, make in GLUED_NEGATIVE.items():
        samples += [{"text": f"see {make(rng)} ok", "spans": [], "group": f"neg:{group}"} for _ in range(per_negative)]
    return samples


# ---------------------------------------------------------------- disguised values, a set of their own (since 31 Dec)
# Values with characters that look like others or aren't shown, and ordinary text with the same characters.

_FULL_WIDTH = {c: c + 0xFEE0 for c in range(0x21, 0x7F)}
_CYRILLIC = str.maketrans("aceopxyABCEHKMOPTX", "\u0430\u0441\u0435\u043e\u0440\u0445\u0443\u0410\u0412\u0421\u0415\u041d\u041a\u041c\u041e\u0420\u0422\u0425")


def _inside(rng, value: str, char: str) -> str:
    at = rng.randint(1, len(value) - 1)
    return value[:at] + char + value[at:]


DISGUISES = {
    "zero-width space": lambda rng, v: _inside(rng, v, "\u200b"), "soft hyphen": lambda rng, v: _inside(rng, v, "\u00ad"),
    "word joiner": lambda rng, v: _inside(rng, v, "\u2060"), "full width": lambda rng, v: v.translate(_FULL_WIDTH),
    "Cyrillic letters": lambda rng, v: v.translate(_CYRILLIC), "no-break spaces": lambda rng, v: v.replace(" ", "\u00a0"),
}
_RUSSIAN = "\u0432 \u0438 \u043d\u0430 \u0437\u0430\u043a\u0430\u0437 \u043d\u043e\u043c\u0435\u0440 \u0434\u043e\u0441\u0442\u0430\u0432\u043a\u0430 \u0441\u0435\u0433\u043e\u0434\u043d\u044f \u041c\u043e\u0441\u043a\u0432\u0430 \u0421\u0420\u041e\u041a \u0420\u0415\u0421\u0422\u041e\u0420\u0410\u041d \u043e\u0442\u0447\u0451\u0442".split()
_PERSIAN = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \u06a9\u062a\u0627\u0628\u200c\u0647\u0627 \u0633\u0641\u0627\u0631\u0634 \u0634\u0645\u0627\u0631\u0647 \u0631\u0648\u0632".split()
_GERMAN = "Donau\u00addampf\u00adschiff Versand\u00adkosten Gr\u00f6\u00dfe Kunden\u00adnummer heute".split()


def _columns(rng, width: int, columns: int) -> str:
    return "\n".join("  ".join(_digits(rng, width) for _ in range(columns)) for _ in range(5))


DISGUISED_NEGATIVE = {
    "russian": lambda rng: " ".join(rng.choices(_RUSSIAN, k=12)) + " " + _digits(rng, rng.randint(2, 9)),
    "persian": lambda rng: " ".join(rng.choices(_PERSIAN, k=8)) + " " + "".join(chr(0x6F0 + int(d)) for d in _digits(rng, 6)),
    "german_soft_hyphens": lambda rng: " ".join(rng.choices(_GERMAN, k=8)) + " " + _digits(rng, 7),
    "emoji": lambda rng: f"\U0001f469\u200d\U0001f4bb\u2764\ufe0f order {_digits(rng, 6)}",
    "amounts": lambda rng: f"{rng.randint(1, 999)}\u00a0{_digits(rng, 3)}\u00a0{_digits(rng, 3)}\u00a0\u20ac",
    "year_ranges": lambda rng: f"{rng.randint(1900, 1999)}\u2013{rng.randint(2000, 2099)}, pp. {_digits(rng, 3)}\u2013{_digits(rng, 3)}",
    "columns_of_5": lambda rng: _columns(rng, 5, 6),
    "columns_of_4_by_6": lambda rng: _columns(rng, 4, 6),
    "columns_of_4_by_4": lambda rng: _columns(rng, 4, 4),
}


def generate_disguised(seed: int = SEED, per_type: int = 200, per_negative: int = 40) -> list[dict]:
    """Values the detectors find as they are, each in one of the disguises that change it."""
    rng = random.Random(seed)
    samples = []
    for typ, make in POSITIVE.items():
        done = 0
        while done < per_type:
            (value, expected), (name, disguise) = make(rng), rng.choice(list(DISGUISES.items()))
            hidden = disguise(rng, value)
            if not expected or hidden == value:
                continue
            text, start = _place(rng.choice(FRAMES), KIND_WORD[typ], hidden)
            samples.append({"text": text, "group": f"{typ}:{name}", "spans": [{"type": typ, "start": start, "end": start + len(hidden)}]})
            done += 1
    for group, make in DISGUISED_NEGATIVE.items():
        samples += [{"text": make(rng), "spans": [], "group": f"neg:{group}"} for _ in range(per_negative)]
    return samples


def _place(frame: str, kind: str, value: str) -> tuple[str, int]:
    pre, post = frame.replace("{kind}", kind).split("{x}")
    pre, post = pre.replace("{{", "{").replace("}}", "}"), post.replace("{{", "{").replace("}}", "}")
    return pre + value + post, len(pre)


def generate(seed: int = SEED, per_type: int = 200, per_negative: int = 40, benign: int = 200) -> list[dict]:
    rng = random.Random(seed)
    samples = []
    for typ, make in POSITIVE.items():
        for _ in range(per_type):
            value, expected = make(rng)
            text, start = _place(rng.choice(FRAMES), KIND_WORD[typ], value)
            samples.append({"text": text, "spans": [{"type": typ, "start": start, "end": start + len(value)}],
                            "group": typ if expected else f"{typ}:expected_miss"})
    for group, make in NEGATIVE.items():
        for _ in range(per_negative):
            text, _ = _place(rng.choice(NEG_FRAMES), "", make(rng))
            samples.append({"text": text, "spans": [], "group": f"neg:{group}"})
    for _ in range(benign):  # 2-3 ordinary sentences per sample
        samples.append({"text": " ".join(rng.sample(BENIGN, rng.randint(2, 3))), "spans": [], "group": "neg:benign"})
    return samples
