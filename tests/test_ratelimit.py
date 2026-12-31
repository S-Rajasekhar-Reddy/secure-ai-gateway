import json

import pytest
from pydantic import ValidationError

from gateway.auth import hash_key
from gateway.ratelimit import MemoryBackend

from .conftest import KEY_A, USAGE, Clock, make_cfg

CHAT = "/v1/chat/completions"
H = {"authorization": f"Bearer {KEY_A}"}


def chat(model="Qwen/Qwen3-8B-FP8", **extra):
    return {"model": model, "messages": [{"role": "user", "content": "hi"}], **extra}


def limited_cfg(rpm=10_000, tpm=10_000_000, **route):
    """team-a with the given limits; the main model's route gets the given max_tokens policy."""
    cfg = make_cfg()
    raw = cfg.model_dump()
    raw["tenants"][0]["limits"] = {"requests_per_minute": rpm, "tokens_per_minute": tpm}
    raw["models"]["Qwen/Qwen3-8B-FP8"].update(route)
    return type(cfg).model_validate(raw)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def backend(clock):
    return MemoryBackend(clock=clock)


# ---------------------------------------------------------------- requests per minute

def test_requests_per_minute_returns_429_with_headers(make_client, upstream, backend):
    c = make_client(limited_cfg(rpm=2), backend)
    for _ in range(2):
        r = c.post(CHAT, headers=H, json=chat())
        assert r.status_code == 200
    assert r.headers["x-ratelimit-limit-requests"] == "2"
    assert r.headers["x-ratelimit-remaining-requests"] == "0"
    r = c.post(CHAT, headers=H, json=chat())
    assert r.status_code == 429
    err = r.json()["error"]
    assert err["type"] == "rate_limit_error" and err["code"] == "requests_rate_limit_exceeded"
    # one request refills every 30 s at 2/min
    assert r.headers["retry-after"] == "30" and int(r.headers["retry-after-ms"]) == 30_000
    assert len(upstream.requests) == 2  # the refused request never reached the model


def test_requests_refill_over_time(make_client, backend, clock):
    c = make_client(limited_cfg(rpm=2), backend)
    assert [c.post(CHAT, headers=H, json=chat()).status_code for _ in range(3)] == [200, 200, 429]
    clock.t += 30
    assert c.post(CHAT, headers=H, json=chat()).status_code == 200


def test_requests_limit_checked_before_body(make_client, backend):
    # Once over the limit, even an invalid body gets 429: the body isn't read.
    c = make_client(limited_cfg(rpm=1), backend)
    c.post(CHAT, headers=H, json=chat())
    r = c.post(CHAT, headers={**H, "content-type": "application/json"}, content=b"not json")
    assert r.status_code == 429


def test_limits_are_per_tenant(make_client, backend):
    from .conftest import KEY_B
    c = make_client(limited_cfg(rpm=1), backend)
    assert c.post(CHAT, headers=H, json=chat()).status_code == 200
    assert c.post(CHAT, headers=H, json=chat()).status_code == 429
    r = c.post(CHAT, headers={"authorization": f"Bearer {KEY_B}"}, json=chat("small"))
    assert r.status_code == 200


# ---------------------------------------------------------------- max_tokens policy

def test_default_max_tokens_injected(client, upstream):
    client.post(CHAT, headers=H, json=chat())
    assert json.loads(upstream.last.content)["max_tokens"] == 1024


@pytest.mark.parametrize("extra", [{"max_tokens": 4097}, {"max_completion_tokens": 5000}])
def test_max_tokens_above_cap_rejected(client, upstream, extra):
    r = client.post(CHAT, headers=H, json=chat(**extra))
    assert r.status_code == 400 and r.json()["error"]["code"] == "max_tokens_too_large"
    assert upstream.requests == []


@pytest.mark.parametrize("extra,code", [
    ({"max_tokens": 0}, "invalid_max_tokens"),
    ({"max_tokens": "100"}, "invalid_max_tokens"),
    ({"max_tokens": True}, "invalid_max_tokens"),
    ({"n": 0}, "invalid_n"),
])
def test_invalid_counts_rejected(client, upstream, extra, code):
    r = client.post(CHAT, headers=H, json=chat(**extra))
    assert r.status_code == 400 and r.json()["error"]["code"] == code and upstream.requests == []


def test_null_max_tokens_gets_default(client, upstream):
    client.post(CHAT, headers=H, json=chat(max_tokens=None))
    assert json.loads(upstream.last.content)["max_tokens"] == 1024


# ---------------------------------------------------------------- tokens per minute

def test_tokens_settled_from_usage(make_client, backend):
    # Each request reserves ~1500+ tokens but uses 7. Without settling, the second would get 429.
    c = make_client(limited_cfg(tpm=2000), backend)
    for _ in range(3):
        r = c.post(CHAT, headers=H, json=chat(max_tokens=1500))
        assert r.status_code == 200
    assert backend.level("team-a:tokens", 2000) == pytest.approx(2000 - 3 * USAGE["total_tokens"])


def test_tokens_per_minute_returns_429(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=2000), backend)
    # Simulate heavy real usage: drain the bucket directly, as a long completion would.
    import asyncio
    asyncio.run(backend.adjust("team-a:tokens", 2000, 1900))
    r = c.post(CHAT, headers=H, json=chat(max_tokens=500))
    assert r.status_code == 429 and r.json()["error"]["code"] == "tokens_rate_limit_exceeded"
    assert r.headers["x-ratelimit-limit-tokens"] == "2000" and int(r.headers["retry-after"]) >= 1
    assert upstream.requests == []


def test_request_larger_than_limit_is_400_not_429(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=3000), backend)
    r = c.post(CHAT, headers=H, json=chat(max_tokens=1000, n=4))  # up to 4000 output tokens
    assert r.status_code == 400 and r.json()["error"]["code"] == "request_exceeds_token_limit"
    assert upstream.requests == []


def test_batched_prompts_multiply_the_estimate(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=3000), backend)
    body = {"model": "Qwen/Qwen3-8B-FP8", "prompt": ["a", "b", "c"], "max_tokens": 1000}
    r = c.post("/v1/completions", headers=H, json=body)
    assert r.status_code == 400 and r.json()["error"]["code"] == "request_exceeds_token_limit"


def test_upstream_client_error_refunds_reservation(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=2000), backend)
    r = c.post(CHAT, headers=H, json=chat("err400-model"))
    assert r.status_code == 400 and "temperature" in r.json()["message"]  # 4xx passes through
    assert backend.level("team-a:tokens", 2000) == pytest.approx(2000)


# ---------------------------------------------------------------- streaming usage

def _stream(c, **extra):
    with c.stream("POST", CHAT, headers=H, json=chat(stream=True, **extra)) as r:
        assert r.status_code == 200
        return "".join(r.iter_text())


def test_stream_usage_requested_settled_and_hidden(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=2000), backend)
    text = _stream(c, max_tokens=1500)
    assert json.loads(upstream.last.content)["stream_options"] == {"include_usage": True}
    assert '"usage"' not in text  # the client didn't ask for it, so the injected chunk is removed
    assert "Hel" in text and text.rstrip().endswith("data: [DONE]")  # held back and re-chunked by inspection
    assert backend.level("team-a:tokens", 2000) == pytest.approx(2000 - USAGE["total_tokens"])


def test_stream_usage_kept_when_client_asked(make_client, upstream, backend):
    c = make_client(limited_cfg(tpm=2000), backend)
    text = _stream(c, stream_options={"include_usage": True})
    assert '"total_tokens":7' in text.replace(" ", "")
    assert backend.level("team-a:tokens", 2000) == pytest.approx(2000 - USAGE["total_tokens"])


def test_access_log_records_tokens(client, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    client.post(CHAT, headers=H, json=chat())
    entry = json.loads(caplog.records[-1].getMessage())
    assert entry["tokens_charged"] == USAGE["total_tokens"] and entry["tokens_reserved"] > 1024


# ---------------------------------------------------------------- upstream errors (decision D)

@pytest.mark.parametrize("model", ["err500-model", "err401-model"])
def test_upstream_errors_hidden_behind_502(make_client, backend, model, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    c = make_client(limited_cfg(tpm=2000), backend)
    r = c.post(CHAT, headers=H, json=chat(model))
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"
    assert "CUDA" not in r.text and "vllm" not in r.text
    assert backend.level("team-a:tokens", 2000) == pytest.approx(2000)  # refunded
    assert json.loads(caplog.records[-1].getMessage())["upstream_status"] in (500, 401)


# ---------------------------------------------------------------- limiter failure (decision C)

class BrokenBackend:
    async def take(self, key, capacity, cost):
        raise ConnectionError("redis down")

    async def adjust(self, key, capacity, delta):
        raise ConnectionError("redis down")


def test_limiter_down_fails_closed_by_default(make_client, upstream):
    r = make_client(make_cfg(), BrokenBackend()).post(CHAT, headers=H, json=chat())
    assert r.status_code == 503 and r.json()["error"]["code"] == "rate_limiter_unavailable"
    assert upstream.requests == []


def test_limiter_down_fails_open_if_configured(make_client):
    cfg = make_cfg(rate_limit={"on_limiter_error": "open"})
    r = make_client(cfg, BrokenBackend()).post(CHAT, headers=H, json=chat())
    assert r.status_code == 200


# ---------------------------------------------------------------- unexpected errors

def test_unexpected_error_is_openai_shaped_500(make_client, caplog):
    async def bug(tenant):
        raise RuntimeError("simulated bug")

    caplog.set_level("INFO", logger="gateway.access")
    c = make_client()
    c.app.state.gw.limiter.check_requests = bug
    r = c.post(CHAT, headers=H, json=chat())
    assert r.status_code == 500 and r.json()["error"]["code"] == "internal_error"
    assert "simulated" not in r.text
    assert json.loads(caplog.records[-1].getMessage())["status"] == 500


# ---------------------------------------------------------------- config (decisions A and B)

def test_tenant_without_limits_rejected():
    raw = make_cfg().model_dump()
    raw["default_limits"] = None
    with pytest.raises(ValidationError, match="unlimited tenants are not allowed"):
        type(make_cfg()).model_validate(raw)


def test_tenant_limits_override_defaults_field_by_field():
    cfg = make_cfg(default_limits={"requests_per_minute": 5, "tokens_per_minute": 100},
                   tenants=[{"name": "t", "key_sha256": [hash_key(KEY_A)], "models": ["small"],
                             "limits": {"requests_per_minute": 9}}])
    eff = cfg.limits_for(cfg.tenants[0])
    assert (eff.requests_per_minute, eff.tokens_per_minute) == (9, 100)


def test_default_max_tokens_must_fit_cap():
    with pytest.raises(ValidationError):
        limited_cfg(default_max_tokens=5000)


_USAGE_EVENTS = [b'data: {"choices":[{"delta":{"content":"Hi"}}]}',
                 b'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}',
                 b"data: [DONE]"]


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r"], ids=["lf", "crlf", "cr"])
@pytest.mark.parametrize("chunk_size", [1, 3, 4096])
def test_usage_tap_handles_any_line_ending_and_chunking(eol, chunk_size):
    from gateway.handlers import _UsageTap
    events = [e + eol + eol for e in _USAGE_EVENTS]
    sse = b"".join(events)
    tap = _UsageTap(stream=True, strip_usage_chunk=True)
    out = b"".join(tap.feed(sse[i:i + chunk_size]) for i in range(0, len(sse), chunk_size)) + tap.finish()
    assert tap.total == 7
    assert out == events[0] + events[2]  # only the injected usage event is removed, bytes otherwise intact


def test_usage_tap_crlf_multiline_event_is_one_event():
    from gateway.handlers import _UsageTap
    sse = (b'data: {"choices":[],\r\ndata: "usage":{"total_tokens":9}}\r\n\r\n'
           b"data: [DONE]\r\n\r\n")
    tap = _UsageTap(stream=True, strip_usage_chunk=True)
    out = b"".join(tap.feed(sse[i:i + 1]) for i in range(len(sse))) + tap.finish()
    assert tap.total == 9 and out == b"data: [DONE]\r\n\r\n"


def test_usage_tap_crlf_stream_is_not_held_back():
    from gateway.handlers import _UsageTap
    tap = _UsageTap(stream=True, strip_usage_chunk=False)
    first = b'data: {"choices":[{"delta":{"content":"Hi"}}]}\r\n\r\n'
    assert tap.feed(first) == first  # forwarded at once, not buffered toward the 64 KiB fallback


def test_usage_tap_cr_usage_event_at_end_of_stream_is_counted():
    from gateway.handlers import _UsageTap
    tap = _UsageTap(stream=True, strip_usage_chunk=True)
    sse = b'data: {"choices":[],"usage":{"total_tokens":5}}\r\r'
    out = tap.feed(sse) + tap.finish()  # trailing CR held by feed, resolved by finish
    assert tap.total == 5 and out == b""


def test_usage_tap_handles_events_split_across_chunks():
    from gateway.handlers import _UsageTap
    sse = (b'data: {"choices":[{"delta":{"content":"Hi"}}]}\n\n'
           b'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}\n\n'
           b"data: [DONE]\n\n")
    tap = _UsageTap(stream=True, strip_usage_chunk=True)
    out = b"".join(tap.feed(sse[i:i + 1]) for i in range(len(sse))) + tap.finish()  # one byte at a time
    assert tap.total == 7 and b"usage" not in out
    assert out == sse.replace(sse.split(b"\n\n")[1] + b"\n\n", b"")
