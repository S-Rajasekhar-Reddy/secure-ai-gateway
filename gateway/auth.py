"""API-key authentication.

Keys look like `sk-gw-<43 url-safe chars>` (256 bits from `secrets`). The gateway stores only
SHA-256(key). A slow password hash (bcrypt, argon2) isn't needed here: the keys are random and
high-entropy, so there is nothing to brute-force from the hash, and a fast hash keeps auth
off the latency budget. The lookup is a dict keyed by the hash, so the secret itself is never
compared byte by byte.
"""
from __future__ import annotations

import hashlib

from .config import GatewayConfig, Tenant
from .errors import GatewayError

KEY_PREFIX = "sk-gw-"


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class KeyStore:
    def __init__(self, cfg: GatewayConfig) -> None:
        self._by_hash: dict[str, Tenant] = {h: t for t in cfg.tenants for h in t.key_sha256}

    def authenticate(self, authorization: str | None) -> Tenant:
        if not authorization:
            raise GatewayError(401, "missing_api_key", "Missing Authorization header (expected 'Bearer sk-gw-...').")
        scheme, _, key = authorization.partition(" ")
        key = key.strip()
        if scheme.lower() != "bearer" or not key:
            raise GatewayError(401, "invalid_auth_scheme", "Authorization must be 'Bearer <api key>'.")
        tenant = self._by_hash.get(hash_key(key)) if key.startswith(KEY_PREFIX) else None
        if tenant is None:
            # Same response for a malformed key and an unknown one: don't tell callers which it was.
            raise GatewayError(401, "invalid_api_key", "Invalid API key.")
        return tenant
