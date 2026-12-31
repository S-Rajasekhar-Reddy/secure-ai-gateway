"""One value of every type the detectors claim to find, and the forms they are hidden in. All made up, or published as
documentation examples."""
from __future__ import annotations

import base64
import json

from gateway.detectors import DETECTOR_TYPES, verhoeff_ok


def b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def jwt(payload: dict, signature: int = 43, **header) -> str:
    return f"{b64url({'alg': 'HS256', **header})}.{b64url(payload)}.{'s' * signature}"


def private_key(lines: int = 20, kind: str = "RSA PRIVATE KEY") -> str:
    return f"-----BEGIN {kind}-----\n" + "MIIEowIBAAKCAQEA\n" * lines + f"-----END {kind}-----"


KEY_LINE = "MIIEowIBAAKCAQEA"
AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documentation key
API_KEY = "sk-proj-" + "a1B2" * 8
CARD = "4111 1111 1111 1111"  # Visa's test number
EMAIL = "jane.doe@example.com"
_AADHAAR = next(n for d in range(10) if verhoeff_ok(n := f"23412341234{d}"))

SECRETS = {"aws_access_key": AWS, "github_token": "ghp_" + "a1B2" * 9, "api_key": API_KEY, "jwt": jwt({"sub": "1"}),
           "private_key": private_key()}
PII = {"email": EMAIL, "card_number": CARD, "phone": "+91 98765 43210", "pan": "ABCPE1234F",
       "aadhaar": f"{_AADHAAR[:4]} {_AADHAAR[4:8]} {_AADHAAR[8:]}"}
assert {*SECRETS, *PII} == {*DETECTOR_TYPES}


def encoded(text: str) -> dict[str, str]:
    raw = text.encode()
    return {"base64": base64.b64encode(raw).decode(), "hex": raw.hex(),
            "URL-encoded": "".join(f"%{b:02x}" for b in raw)}


def full_width(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


def strings(obj) -> list[str]:
    """Every string anywhere in a JSON value, keys included."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in (k, *strings(v))]
    return [s for v in obj for s in strings(v)] if isinstance(obj, list) else []
