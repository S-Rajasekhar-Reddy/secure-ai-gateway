"""The Redis backend against a real redis-server (the Lua script runs for real).

Most tests use the small test client in miniredis.py. `test_with_redis_py` uses the real redis-py client
and runs only when redis-py is installed and REDIS_URL points at a Redis you're happy to write test keys to.
"""
import asyncio
import importlib.util
import os

import anyio
import pytest

from gateway.config import TracingSettings
from gateway.handlers import Gateway, _settle
from gateway.tracing import Tracing
from gateway.ratelimit import RedisBackend

from .conftest import KEY_A, make_cfg
from .miniredis import MiniRedis

H = {"authorization": f"Bearer {KEY_A}"}
CHAT = "/v1/chat/completions"


def chat(**extra):
    return {"model": "Qwen/Qwen3-8B-FP8", "messages": [{"role": "user", "content": "hi"}], **extra}


def run(coro):
    return asyncio.run(coro)


def test_take_until_empty_then_refuse(mini_redis):
    b = RedisBackend(mini_redis, prefix="t:")
    for i in range(3):
        t = run(b.take("k", 3, 1))
        assert t.allowed and t.remaining == pytest.approx(2 - i, abs=0.01)
    t = run(b.take("k", 3, 1))
    assert not t.allowed
    assert t.wait_s == pytest.approx(20, abs=0.5)    # 3/min refills one every 20 s
    assert t.reset_s == pytest.approx(60, abs=0.5)


def test_buckets_shared_across_replicas(mini_redis, redis_port):
    # Two backends = two gateway replicas: they see the same bucket.
    a = RedisBackend(mini_redis, prefix="t:")
    b = RedisBackend(MiniRedis(port=redis_port), prefix="t:")
    assert run(a.take("k", 2, 1)).allowed
    assert run(b.take("k", 2, 1)).allowed
    assert not run(a.take("k", 2, 1)).allowed


def test_adjust_refunds_up_to_capacity_and_allows_debt(mini_redis):
    b = RedisBackend(mini_redis, prefix="t:")
    run(b.take("k", 1000, 900))
    run(b.adjust("k", 1000, -5000))                       # refund more than was taken
    assert run(b.take("k", 1000, 0)).remaining == pytest.approx(1000, abs=1)
    run(b.adjust("k", 1000, 1500))                        # charge more than is left: debt
    t = run(b.take("k", 1000, 1))
    assert not t.allowed and t.remaining == pytest.approx(-500, abs=1)


def test_refill_uses_redis_time(mini_redis):
    b = RedisBackend(mini_redis, prefix="t:")
    run(b.take("k", 6000, 6000))                          # 6000/min = 100 per second
    assert not run(b.take("k", 6000, 10)).allowed
    run(asyncio.sleep(0.25))
    assert run(b.take("k", 6000, 10)).allowed


def test_keys_expire_and_use_prefix(mini_redis):
    b = RedisBackend(mini_redis, prefix="sag:rl:")
    run(b.take("team-a:tokens", 600, 300))
    ttl = run(mini_redis.execute("TTL", "sag:rl:team-a:tokens"))
    assert 60 < ttl <= 60 + 31                            # time to refill 300 at 10/s, plus 60 s


def test_gateway_end_to_end_with_redis(make_client, upstream, mini_redis):
    cfg = make_cfg(default_limits={"requests_per_minute": 2, "tokens_per_minute": 100_000})
    c = make_client(cfg, RedisBackend(mini_redis))
    assert [c.post(CHAT, headers=H, json=chat()).status_code for _ in range(3)] == [200, 200, 429]
    assert len(upstream.requests) == 2
    # Each request reserved ~1050 tokens and was settled to the fake upstream's usage (7). Without
    # settling, the bucket would be ~2100 down; with it, at most 14 (it also refills while the test runs).
    level = float(run(mini_redis.execute("HGET", "sag:rl:team-a:tokens", "level")))
    assert level >= 100_000 - 2 * 7 - 0.01


def test_redis_down_fails_closed(make_client, upstream):
    c = make_client(make_cfg(), RedisBackend(MiniRedis(port=1)))  # nothing listens on port 1
    r = c.post(CHAT, headers=H, json=chat())
    assert r.status_code == 503 and r.json()["error"]["code"] == "rate_limiter_unavailable"
    assert upstream.requests == []


def test_settle_survives_cancellation():
    # A client disconnect cancels the response; settling must still complete.
    done = []

    class SlowLimiter:
        async def settle(self, tenant, reserved, actual):
            await anyio.sleep(0.05)
            done.append((tenant, reserved, actual))

    class FakeGw:
        limiter = SlowLimiter()

    async def main():
        with anyio.CancelScope() as scope:
            scope.cancel()
            await _settle(FakeGw(), Tracing(TracingSettings()).request({}), "team-a", 100, 7)

    anyio.run(main)
    assert done == [("team-a", 100, 7)]


def test_redis_config_needs_url_env(monkeypatch):
    monkeypatch.delenv("P2_TEST_REDIS_URL", raising=False)
    cfg = make_cfg(rate_limit={"backend": "redis", "redis_url_env": "P2_TEST_REDIS_URL"})
    gw = Gateway(cfg)
    with pytest.raises(RuntimeError, match="P2_TEST_REDIS_URL"):
        run(gw.start())


@pytest.mark.skipif(not (importlib.util.find_spec("redis") and os.environ.get("REDIS_URL")),
                    reason="needs redis-py and REDIS_URL")
def test_with_redis_py(make_client, upstream):
    """The production path: config → redis.asyncio client → Lua script → 429."""
    cfg = make_cfg(rate_limit={"backend": "redis", "redis_key_prefix": "sag:test:"},
                   default_limits={"requests_per_minute": 2, "tokens_per_minute": 100_000})
    c = make_client(cfg)  # no injected backend: the gateway builds it from REDIS_URL
    try:
        assert [c.post(CHAT, headers=H, json=chat()).status_code for _ in range(3)] == [200, 200, 429]
    finally:
        import redis
        r = redis.Redis.from_url(os.environ["REDIS_URL"])
        keys = list(r.scan_iter("sag:test:*"))
        if keys:
            r.delete(*keys)
        r.close()
