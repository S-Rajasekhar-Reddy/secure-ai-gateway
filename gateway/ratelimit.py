"""Per-tenant rate limits: requests per minute and tokens per minute.

Each limit is a token bucket whose capacity is the per-minute limit, refilled continuously
(limit / 60 per second), so a tenant can burst up to one minute's worth and then runs at the limit.

Token accounting is reserve-then-settle:
  1. before forwarding, reserve an estimate (prompt bytes / 4 + max output tokens x sequences);
  2. after the response, settle against the real `usage.total_tokens`: refund the difference, or
     charge the extra. The tokens bucket may go negative (debt), which delays the tenant's next
     requests, so an under-estimate can't be used to exceed the limit for long.
  If the real usage never arrives (client disconnected, unparseable body), the estimate stands.

Backends hold the buckets. `MemoryBackend` is per process (one replica only); `RedisBackend` shares
them across replicas. Backend failures follow `rate_limit.on_limiter_error` (closed: 503, open: allow).
"""
from __future__ import annotations

import logging
import math
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .config import GatewayConfig
from .errors import GatewayError

log = logging.getLogger("gateway.ratelimit")


@dataclass(frozen=True)
class Take:
    allowed: bool
    remaining: float    # bucket level after the take (or now, if refused)
    wait_s: float       # if refused: seconds until `cost` would fit
    reset_s: float      # seconds until the bucket is full again


class Backend(Protocol):
    async def take(self, key: str, capacity: int, cost: float) -> Take: ...
    async def adjust(self, key: str, capacity: int, delta: float) -> None: ...


class MemoryBackend:
    """Buckets in a dict. Nothing awaits inside an operation, so each one is atomic on the event loop."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (level, last update)

    def _level(self, key: str, capacity: int) -> tuple[float, float]:
        now = self._clock()
        level, ts = self._buckets.get(key, (float(capacity), now))
        return min(float(capacity), level + (now - ts) * capacity / 60.0), now

    async def take(self, key: str, capacity: int, cost: float) -> Take:
        level, now = self._level(key, capacity)
        rate = capacity / 60.0
        if level >= cost:
            level -= cost
            self._buckets[key] = (level, now)
            return Take(True, level, 0.0, (capacity - level) / rate)
        self._buckets[key] = (level, now)
        return Take(False, level, (cost - level) / rate, (capacity - level) / rate)

    async def adjust(self, key: str, capacity: int, delta: float) -> None:
        level, now = self._level(key, capacity)
        self._buckets[key] = (min(float(capacity), level - delta), now)

    def level(self, key: str, capacity: int) -> float:  # for tests and debugging
        return self._level(key, capacity)[0]


# One bucket operation, atomic in Redis. Uses Redis's clock (TIME), so clock skew between gateway
# replicas doesn't matter. KEYS[1] = bucket; ARGV = capacity, amount, mode ("take" or "adjust").
# Returns {allowed (1/0), level as a string} (Lua numbers would be truncated to integers).
# The key expires once the bucket would be full again, so idle tenants leave nothing behind.
BUCKET_LUA = """
local capacity = tonumber(ARGV[1])
local amount = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local rate = capacity / 60
local v = redis.call('HMGET', KEYS[1], 'level', 'ts')
local level = tonumber(v[1])
local ts = tonumber(v[2])
if level == nil or ts == nil then
  level = capacity
  ts = now
end
level = math.min(capacity, level + math.max(0, now - ts) * rate)
local allowed = 1
if ARGV[3] == 'take' then
  if level >= amount then level = level - amount else allowed = 0 end
else
  level = math.min(capacity, level - amount)
end
redis.call('HSET', KEYS[1], 'level', tostring(level), 'ts', tostring(now))
redis.call('EXPIRE', KEYS[1], math.ceil((capacity - level) / rate) + 60)
return {allowed, tostring(level)}
"""


class RedisBackend:
    """Buckets in Redis, shared by every gateway replica. Each operation is one Lua script call.

    `client` is a `redis.asyncio.Redis` (anything with its `eval(script, numkeys, *keys_and_args)` works,
    which keeps this module free of a hard dependency on redis-py)."""

    def __init__(self, client, prefix: str = "sag:rl:") -> None:
        self.client = client
        self.prefix = prefix

    async def _run(self, key: str, capacity: int, amount: float, mode: str) -> tuple[bool, float]:
        allowed, level = await self.client.eval(BUCKET_LUA, 1, self.prefix + key, capacity, repr(float(amount)), mode)
        return int(allowed) == 1, float(level)

    async def take(self, key: str, capacity: int, cost: float) -> Take:
        allowed, level = await self._run(key, capacity, cost, "take")
        rate = capacity / 60.0
        wait = 0.0 if allowed else (cost - level) / rate
        return Take(allowed, level, wait, (capacity - level) / rate)

    async def adjust(self, key: str, capacity: int, delta: float) -> None:
        await self._run(key, capacity, delta, "adjust")

    async def aclose(self) -> None:
        close = getattr(self.client, "aclose", None) or getattr(self.client, "close", None)
        if close is not None:
            await close()


def redis_backend_from_config(cfg: GatewayConfig) -> RedisBackend:
    """Build the Redis backend from config. The URL (which may hold a password) comes from an env var."""
    rl = cfg.rate_limit
    url = os.environ.get(rl.redis_url_env)
    if not url:
        raise RuntimeError(f"rate_limit.backend is redis but env var {rl.redis_url_env} is not set "
                           "(e.g. redis://localhost:6379/0)")
    try:
        import redis.asyncio as aioredis
    except ImportError:
        raise RuntimeError("rate_limit.backend is redis but the 'redis' package is not installed") from None
    client = aioredis.from_url(url, socket_timeout=rl.redis_timeout_s, socket_connect_timeout=rl.redis_timeout_s)
    return RedisBackend(client, prefix=rl.redis_key_prefix)


def _headers(kind: str, limit: int, t: Take) -> dict[str, str]:
    # Same names as the OpenAI API, so existing clients and dashboards understand them.
    return {f"x-ratelimit-limit-{kind}": str(limit),
            f"x-ratelimit-remaining-{kind}": str(max(0, math.floor(t.remaining))),
            f"x-ratelimit-reset-{kind}": f"{t.reset_s:.3f}s"}


_MAX_SHOWN = 10**15  # larger token estimates are not spelled out in the error message


class RateLimiter:
    def __init__(self, cfg: GatewayConfig, backend: Backend) -> None:
        self.backend = backend
        self.fail_open = cfg.rate_limit.on_limiter_error == "open"
        self.limits = {t.name: cfg.limits_for(t) for t in cfg.tenants}

    async def _take(self, key: str, capacity: int, cost: float) -> Take | None:
        try:
            return await self.backend.take(key, capacity, cost)
        except Exception:
            if self.fail_open:
                log.warning("rate limiter backend failed; allowing request (on_limiter_error=open)", exc_info=True)
                return None
            log.error("rate limiter backend failed; rejecting request (on_limiter_error=closed)", exc_info=True)
            raise GatewayError(503, "rate_limiter_unavailable",
                               "Rate limiting is temporarily unavailable; retry shortly.") from None

    @staticmethod
    def _too_many(kind: str, limit: int, t: Take) -> GatewayError:
        wait = max(t.wait_s, 0.001)
        headers = {**_headers(kind, limit, t), "retry-after": str(max(1, math.ceil(wait))),
                   "retry-after-ms": str(math.ceil(wait * 1000))}
        return GatewayError(429, f"{kind}_rate_limit_exceeded",
                            f"Rate limit reached for {kind} per minute ({limit}). Retry after {wait:.1f}s.", headers)

    async def check_requests(self, tenant: str) -> dict[str, str]:
        limit = self.limits[tenant].requests_per_minute
        t = await self._take(f"{tenant}:requests", limit, 1)
        if t is None:
            return {}
        if not t.allowed:
            raise self._too_many("requests", limit, t)
        return _headers("requests", limit, t)

    async def reserve_tokens(self, tenant: str, estimate: int) -> dict[str, str]:
        limit = self.limits[tenant].tokens_per_minute
        if estimate > limit:
            # Waiting can never make this fit, so 400, not 429 (SDKs retry 429s automatically).
            # `n` can make the estimate longer than Python agrees to print (4,300 digits).
            shown = estimate if estimate <= _MAX_SHOWN else f"more than {_MAX_SHOWN}"
            raise GatewayError(400, "request_exceeds_token_limit",
                               f"This request may use up to {shown} tokens, more than this key's limit of "
                               f"{limit} tokens per minute. Lower max_tokens, n or the prompt size.")
        t = await self._take(f"{tenant}:tokens", limit, estimate)
        if t is None:
            return {}
        if not t.allowed:
            raise self._too_many("tokens", limit, t)
        return _headers("tokens", limit, t)

    async def settle(self, tenant: str, reserved: int, actual: int) -> None:
        """Charge `actual - reserved` (negative = refund). Never raises: it runs after the response."""
        if actual == reserved:
            return
        try:
            await self.backend.adjust(f"{tenant}:tokens", self.limits[tenant].tokens_per_minute, actual - reserved)
        except Exception:
            log.warning("rate limiter settle failed for tenant %s", tenant, exc_info=True)
