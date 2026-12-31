"""Gateway configuration: upstream backends, the model routing table and tenants.

Loaded once at startup from a YAML file (GATEWAY_CONFIG, default config/gateway.yaml).
API keys never appear in the file: each tenant lists the SHA-256 of its keys.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
# One MCP tool, or every tool whose name starts with what comes before the `*`.
_TOOL_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}\*?|\*")
_MCP_SERVER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_ORIGIN = re.compile(r"https?://[a-z0-9.\-\[\]:]+")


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
    # Output-token policy. Without a cap the token estimate (and the model's output) is unbounded:
    # requests without max_tokens get the default; requests above the cap get a 400.
    # Keep the cap well under the model's context length (prompt + output must fit).
    default_max_tokens: int = Field(default=1024, gt=0)
    max_tokens_cap: int = Field(default=4096, gt=0)

    @model_validator(mode="after")
    def _default_within_cap(self) -> "Route":
        if self.default_max_tokens > self.max_tokens_cap:
            raise ValueError("default_max_tokens must not exceed max_tokens_cap")
        return self


class Limits(_Strict):
    # Per-tenant token buckets: capacity = the per-minute limit, refilled continuously.
    requests_per_minute: int | None = Field(default=None, gt=0)
    tokens_per_minute: int | None = Field(default=None, gt=0)


Action = Literal["redact", "block", "flag", "off"]


class DirectionPolicy(_Strict):
    """What to do with each category found in one direction (request text, for now). None = inherit."""
    secrets: Action | None = None
    pii: Action | None = None

    def over(self, base: "DirectionPolicy") -> "DirectionPolicy":
        """This policy's fields, falling back to `base` field by field."""
        return type(self)(**{k: getattr(self, k) or getattr(base, k) for k in type(self).model_fields})

    def action(self, category: str) -> str:
        return getattr(self, category, None) or "off"


class InputPolicy(DirectionPolicy):
    """Request side: also prompt injection (block or flag; there's nothing to redact)."""
    injection: Literal["block", "flag", "off"] | None = None


# Built-in defaults (docs/design.md, phase 5): a secret in a prompt is almost always a mistake, so block
# it; personal data is replaced with placeholders so the request still works; injection heuristics miss
# and misfire too often to block by default, so they are logged.
DEFAULT_INPUT_POLICY = InputPolicy(secrets="block", pii="redact", injection="flag")
# Output: the request was fine and tokens were spent, so the default keeps the response and redacts.
DEFAULT_OUTPUT_POLICY = DirectionPolicy(secrets="redact", pii="redact")


class InspectionSettings(_Strict):
    enabled: bool = True
    input: InputPolicy = InputPolicy()
    output: DirectionPolicy = DirectionPolicy()
    # Streams: text is released once it is this many characters behind the newest text (and never in the
    # middle of a finding). Larger catches longer values split across chunks; smaller delays text less.
    stream_holdback_chars: int = Field(default=256, ge=32, le=4096)
    # Injection score (0-1, gateway/injection.py) at or above which the injection action applies.
    injection_threshold: float = Field(default=0.5, gt=0, le=1)


class TenantInspection(_Strict):
    input: InputPolicy = InputPolicy()
    output: DirectionPolicy = DirectionPolicy()
    stream_holdback_chars: int | None = Field(default=None, ge=32, le=4096)  # None = the gateway's


# Every client request of MCP 2026-07-28. A method outside this list can't be allowed: the gateway wouldn't
# know which body field its Mcp-Name header has to match.
McpMethod = Literal["server/discover", "tools/list", "tools/call", "prompts/list", "prompts/get", "resources/list",
                    "resources/read", "resources/templates/list", "completion/complete", "subscriptions/listen"]


class McpServer(_Strict):
    url: str  # the server's full MCP endpoint, e.g. http://tools:8000/mcp
    # Name of an env var holding the server's own credential, sent as a Bearer token.
    api_key_env: str | None = None
    connect_timeout_s: float = Field(default=5.0, gt=0)
    read_timeout_s: float = Field(default=300.0, gt=0)  # the longest silence, also within an SSE stream

    @field_validator("url")
    @classmethod
    def _http(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class McpSettings(_Strict):
    servers: dict[str, McpServer] = {}
    # Browser origins that may call /mcp, compared exactly. A request with any other Origin gets a 403;
    # one without the header (anything that isn't a browser) is not affected.
    allowed_origins: list[str] = []

    @field_validator("servers")
    @classmethod
    def _names(cls, v: dict[str, McpServer]) -> dict[str, McpServer]:
        for name in v:
            if not _MCP_SERVER_NAME.fullmatch(name):
                raise ValueError(f"MCP server name {name!r} must be lowercase letters, digits and dashes (it is in the URL)")
        return v

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, v: list[str]) -> list[str]:
        for o in v:
            if not _ORIGIN.fullmatch(o):
                raise ValueError(f"allowed_origins: {o!r} is not an origin like https://app.example.com (no path, "
                                 "no wildcard, lowercase)")
        return v


class ToolRules(_Strict):
    """Tools by exact name or `prefix*` (`*` alone = all), case-sensitive. Deny wins; a tool in neither is denied."""
    allow: list[str] = []
    deny: list[str] = []

    @field_validator("allow", "deny")
    @classmethod
    def _patterns(cls, v: list[str]) -> list[str]:
        for p in v:
            if not _TOOL_PATTERN.fullmatch(p):
                raise ValueError(f"tool rule {p!r} must be a tool name (letters, digits, `.`, `_`, `-`; at most 128) "
                                 "with an optional `*` at the end")
        return v


class McpAccess(_Strict):
    """What a tenant may do on one MCP server. Without tool rules it can list and call no tools."""
    methods: list[McpMethod] = Field(default=["server/discover", "tools/list", "tools/call"], min_length=1)
    tools: ToolRules = ToolRules()


class Tenant(_Strict):
    name: str
    key_sha256: list[str] = Field(min_length=1)
    models: list[str] = Field(min_length=1)
    # Overrides default_limits field by field. Every tenant must end up with both limits.
    limits: Limits | None = None
    # Overrides the gateway's inspection policy category by category.
    inspection: TenantInspection | None = None
    # MCP servers this tenant may use, by name. Not listed = no access.
    mcp: dict[str, McpAccess] = {}

    @field_validator("key_sha256")
    @classmethod
    def _hex(cls, v: list[str]) -> list[str]:
        for h in v:
            if not _SHA256_HEX.match(h):
                raise ValueError("key_sha256 entries must be 64 lowercase hex chars (use `python -m gateway.keys new`)")
        return v


class RateLimitSettings(_Strict):
    # memory: per process, so run ONE replica with it. redis: shared by all replicas.
    backend: Literal["memory", "redis"] = "memory"
    # Redis: the URL comes from this env var (it may contain a password), e.g. redis://redis:6379/0
    redis_url_env: str = "REDIS_URL"
    redis_key_prefix: str = "sag:rl:"
    # Short on purpose: a slow Redis must not stall every request. Exceeding it counts as a failure.
    redis_timeout_s: float = Field(default=0.5, gt=0)
    # If the limiter backend fails: "closed" rejects with 503 (cost and abuse control),
    # "open" lets requests through unlimited and logs a warning (availability).
    on_limiter_error: Literal["closed", "open"] = "closed"


def _otlp_base_url(name: str, v: str | None, signal_path: str) -> str | None:
    if v is None:
        return None
    if not v.startswith(("http://", "https://")):
        raise ValueError(f"{name} must start with http:// or https:// (OTLP/HTTP, usually port 4318)")
    return v.rstrip("/").removesuffix(signal_path)


class TracingSettings(_Strict):
    # Base URL of an OTLP/HTTP receiver, e.g. http://otel-collector:4318 (the gateway adds /v1/traces).
    # Not set = tracing off: no spans, no x-trace-id, no traceparent sent to the upstream.
    otlp_endpoint: str | None = None
    # Share of requests to trace. The gateway decides; a caller's traceparent can't change it.
    sample_ratio: float = Field(default=1.0, ge=0, le=1)
    service_name: str = Field(default="secure-ai-gateway", min_length=1)

    @field_validator("otlp_endpoint")
    @classmethod
    def _base_url(cls, v: str | None) -> str | None:
        return _otlp_base_url("otlp_endpoint", v, "/v1/traces")


class AuditSettings(_Strict):
    # Existing directory for the audit log; every start of the gateway writes its own file there.
    # Not set = no audit log.
    directory: str | None = Field(default=None, min_length=1)
    # If an event can't be written: "closed" answers 503 (nothing happens unrecorded), "open" keeps
    # serving and logs an error.
    on_write_error: Literal["closed", "open"] = "closed"
    # Also write each event to the container log.
    copy_to_log: bool = False
    # Base URL of an OTLP/HTTP receiver for checkpoints (the gateway adds /v1/logs). Not set = none, and then
    # a log that was cut short or rewritten as a whole can't be told from a good one.
    checkpoint_otlp_endpoint: str | None = None
    # A checkpoint at the start, after every this many events, and at shutdown.
    checkpoint_every: int = Field(default=100, ge=1)
    # Refusals without a tenant (a bad key) are recorded with a hash of the client's address, keyed with the secret in this
    # env var (at least 16 characters). Not set = without it. See gateway/client_ref.py.
    address_key_env: str = Field(default="AUDIT_ADDRESS_KEY", min_length=1)

    @field_validator("checkpoint_otlp_endpoint")
    @classmethod
    def _base_url(cls, v: str | None) -> str | None:
        return _otlp_base_url("checkpoint_otlp_endpoint", v, "/v1/logs")


class RequestLimits(_Strict):
    """Limits on any one request, whoever sends it. Rates are per tenant: default_limits and tenants[].limits."""
    # For the whole request body, not for each piece of it: sending slowly doesn't extend it.
    body_read_timeout_seconds: float = Field(default=30.0, gt=0, allow_inf_nan=False)


class GatewayConfig(_Strict):
    max_body_bytes: int = Field(default=1_048_576, gt=0)
    limits: RequestLimits = RequestLimits()
    default_limits: Limits | None = None
    rate_limit: RateLimitSettings = RateLimitSettings()
    inspection: InspectionSettings = InspectionSettings()
    tracing: TracingSettings = TracingSettings()
    audit: AuditSettings = AuditSettings()
    mcp: McpSettings = McpSettings()
    upstreams: dict[str, Upstream]
    models: dict[str, Route]
    tenants: list[Tenant]

    def limits_for(self, tenant: Tenant) -> Limits:
        d = self.default_limits or Limits()
        t = tenant.limits or Limits()
        return Limits(requests_per_minute=t.requests_per_minute or d.requests_per_minute,
                      tokens_per_minute=t.tokens_per_minute or d.tokens_per_minute)

    def input_policy_for(self, tenant: Tenant) -> InputPolicy | None:
        """Effective request-text policy (tenant over gateway over built-in defaults); None if disabled."""
        if not self.inspection.enabled:
            return None
        pol = self.inspection.input.over(DEFAULT_INPUT_POLICY)
        return tenant.inspection.input.over(pol) if tenant.inspection else pol

    def output_policy_for(self, tenant: Tenant) -> DirectionPolicy | None:
        """Effective model-output policy; None if inspection is disabled or every category is off."""
        if not self.inspection.enabled:
            return None
        pol = self.inspection.output.over(DEFAULT_OUTPUT_POLICY)
        pol = tenant.inspection.output.over(pol) if tenant.inspection else pol
        return None if pol.action("secrets") == pol.action("pii") == "off" else pol

    def stream_holdback_for(self, tenant: Tenant) -> int:
        own = tenant.inspection.stream_holdback_chars if tenant.inspection else None
        return own or self.inspection.stream_holdback_chars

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
            eff = self.limits_for(t)
            if eff.requests_per_minute is None or eff.tokens_per_minute is None:
                raise ValueError(f"tenant {t.name!r} needs requests_per_minute and tokens_per_minute "
                                 "(on the tenant or in default_limits): unlimited tenants are not allowed")
            for m in t.models:
                if m not in self.models:
                    raise ValueError(f"tenant {t.name!r} allows unknown model {m!r}")
            for s in t.mcp:
                if s not in self.mcp.servers:
                    raise ValueError(f"tenant {t.name!r} allows unknown MCP server {s!r}")
            for h in t.key_sha256:
                if h in seen_keys:
                    raise ValueError(f"key hash used by more than one tenant ({t.name!r})")
                seen_keys.add(h)
        return self


def load_config(path: str | os.PathLike | None = None) -> GatewayConfig:
    path = Path(path or os.environ.get("GATEWAY_CONFIG", "config/gateway.yaml"))
    with path.open() as f:
        return GatewayConfig.model_validate(yaml.safe_load(f))
