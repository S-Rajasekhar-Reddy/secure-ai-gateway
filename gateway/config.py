"""Gateway configuration: upstream backends, the model routing table and tenants.

Loaded once at startup from a YAML file (GATEWAY_CONFIG, default config/gateway.yaml).
API keys never appear in the file: each tenant lists the SHA-256 of its keys.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Upstream(_Strict):
    base_url: str
    # Name of an env var holding the upstream's own API key (e.g. vLLM --api-key). The value never goes in the file.
    api_key_env: str | None = None
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 300.0  # long generations stream for minutes

    @field_validator("base_url")
    @classmethod
    def _no_trailing_slash(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        return v.rstrip("/")


class Route(_Strict):
    upstream: str
    # Name the upstream knows the model by, if it differs from the public name.
    upstream_model: str | None = None


class Limits(_Strict):
    # Enforced from phase 4, part 2 (rate limiting). Parsed now so configs don't change shape later.
    requests_per_minute: int | None = Field(default=None, gt=0)
    tokens_per_minute: int | None = Field(default=None, gt=0)


class Tenant(_Strict):
    name: str
    key_sha256: list[str] = Field(min_length=1)
    models: list[str] = Field(min_length=1)
    limits: Limits = Limits()

    @field_validator("key_sha256")
    @classmethod
    def _hex(cls, v: list[str]) -> list[str]:
        for h in v:
            if not _SHA256_HEX.match(h):
                raise ValueError("key_sha256 entries must be 64 lowercase hex chars (use `python -m gateway.keys new`)")
        return v


class GatewayConfig(_Strict):
    max_body_bytes: int = Field(default=1_048_576, gt=0)
    upstreams: dict[str, Upstream]
    models: dict[str, Route]
    tenants: list[Tenant]

    @model_validator(mode="after")
    def _cross_refs(self) -> "GatewayConfig":
        for name, route in self.models.items():
            if route.upstream not in self.upstreams:
                raise ValueError(f"model {name!r} routes to unknown upstream {route.upstream!r}")
        seen_names: set[str] = set()
        seen_keys: set[str] = set()
        for t in self.tenants:
            if t.name in seen_names:
                raise ValueError(f"duplicate tenant name {t.name!r}")
            seen_names.add(t.name)
            for m in t.models:
                if m not in self.models:
                    raise ValueError(f"tenant {t.name!r} allows unknown model {m!r}")
            for h in t.key_sha256:
                if h in seen_keys:
                    raise ValueError(f"key hash used by more than one tenant ({t.name!r})")
                seen_keys.add(h)
        return self


def load_config(path: str | os.PathLike | None = None) -> GatewayConfig:
    path = Path(path or os.environ.get("GATEWAY_CONFIG", "config/gateway.yaml"))
    with path.open() as f:
        return GatewayConfig.model_validate(yaml.safe_load(f))
