import asyncio
import json

import httpx
import pytest

from gateway.asgi import create_starlette_app

from .conftest import KEY_A, KEY_B, make_cfg

CHAT = "/v1/chat/completions"


def auth(key=KEY_A):
    return {"authorization": f"Bearer {key}"}


def chat(model="Qwen/Qwen3-8B-FP8", **extra):
    return {"model": model, "messages": [{"role": "user", "content": "hi"}], **extra}


def test_healthz_needs_no_key(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_models_lists_only_the_tenants_models(client):
    r = client.get("/v1/models", headers=auth(KEY_B))
    assert r.status_code == 200
    assert [m["id"] for m in r.json()["data"]] == ["small"]


def test_models_requires_key(client):
    r = client.get("/v1/models")
    assert r.status_code == 401 and r.json()["error"]["code"] == "missing_api_key"


def test_chat_proxied(client, upstream):
    r = client.post(CHAT, headers=auth(), json=chat())
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "Hello"
    sent = upstream.last
    assert sent.url.path == CHAT and sent.url.host == "vllm"
    assert json.loads(sent.content)["model"] == "Qwen/Qwen3-8B-FP8"
    # the gateway's id flows to the upstream and back to the client
    assert sent.headers["x-request-id"] == r.headers["x-request-id"]


def test_client_key_is_not_forwarded(client, upstream):
    client.post(CHAT, headers=auth(), json=chat())
    assert "authorization" not in upstream.last.headers


def test_upstream_headers_are_filtered(client):
    r = client.post(CHAT, headers=auth(), json=chat())
    assert "server" not in r.headers


def test_upstream_model_alias(client, upstream):
    r = client.post(CHAT, headers=auth(), json=chat("small"))
    assert r.status_code == 200
    assert json.loads(upstream.last.content)["model"] == "Qwen/Qwen3-1.7B"


def test_streaming_passthrough(make_client):
    # Output inspection off: chunks pass through as the upstream sent them (inspection: test_output_filter).
    client = make_client(make_cfg(inspection={"output": {"secrets": "off", "pii": "off"}}))
    with client.stream("POST", CHAT, headers=auth(), json=chat(stream=True)) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        text = "".join(r.iter_text())
    assert '"Hel"' in text and '"lo"' in text and text.rstrip().endswith("data: [DONE]")


def test_completions_endpoint_also_proxied(client, upstream):
    r = client.post("/v1/completions", headers=auth(), json={"model": "small", "prompt": "hi"})
    assert r.status_code == 200 and upstream.last.url.path == "/v1/completions"


@pytest.mark.parametrize("key,model,status,code", [
    (KEY_B, "Qwen/Qwen3-8B-FP8", 404, "model_not_found"),   # exists, not allowed for team-b
    (KEY_A, "ghost-model", 404, "model_not_found"),         # doesn't exist: same answer
    (KEY_A, None, 400, "missing_model"),
    (KEY_A, 123, 400, "missing_model"),
])
def test_model_authorization(client, upstream, key, model, status, code):
    body = chat()
    if model is None:
        del body["model"]
    else:
        body["model"] = model
    r = client.post(CHAT, headers=auth(key), json=body)
    assert r.status_code == status and r.json()["error"]["code"] == code
    assert upstream.requests == []  # rejected requests never reach the model


def test_bad_key_never_reaches_upstream(client, upstream):
    r = client.post(CHAT, headers=auth("sk-gw-wrong"), json=chat())
    assert r.status_code == 401 and upstream.requests == []


def test_body_too_large(client, upstream):
    big = chat(messages=[{"role": "user", "content": "x" * 5000}])
    r = client.post(CHAT, headers=auth(), json=big)
    assert r.status_code == 413 and upstream.requests == []


def test_body_too_large_without_content_length(client, upstream):
    def gen():
        yield b'{"model":"small","messages":[{"role":"user","content":"'
        yield b"x" * 5000
        yield b'"}]}'
    r = client.post(CHAT, headers={**auth(), "content-type": "application/json"}, content=gen())
    assert r.status_code == 413 and upstream.requests == []


@pytest.mark.parametrize("content,ctype,status", [
    (b"not json", "application/json", 400),
    (b"[1,2]", "application/json", 400),
    (b'{"model":"small"}', "text/plain", 415),
])
def test_bad_bodies(client, upstream, content, ctype, status):
    r = client.post(CHAT, headers={**auth(), "content-type": ctype}, content=content)
    assert r.status_code == status and upstream.requests == []


def with_extra(value: str) -> bytes:
    """A valid chat request with one more field, whose value is raw JSON text."""
    return json.dumps(chat())[:-1].encode() + b', "x": ' + value.encode() + b"}"


def post_raw(client, content: bytes):
    return client.post(CHAT, headers={**auth(), "content-type": "application/json"}, content=content)


def tokens_held(client) -> float:
    """What team-a's token bucket is short of being full (in-memory backend)."""
    limiter = client.app.state.gw.limiter
    limit = limiter.limits["team-a"].tokens_per_minute
    return limit - limiter.backend.level("team-a:tokens", limit)


@pytest.mark.parametrize("content", [
    with_extra("9" * 5000),
    with_extra("-" + "9" * 5000),
    b"[" * 200_000,
    b'{"a":' * 200_000,
    with_extra("[" * 200_000 + "]" * 200_000),
], ids=["5,000 digits", "5,000 digits, negative", "open lists", "open objects", "closed lists"])
def test_json_the_parser_gives_up_on_is_400(make_client, upstream, content):
    client = make_client(make_cfg(max_body_bytes=2_000_000))
    r = post_raw(client, content)
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_json"
    assert upstream.requests == [] and tokens_held(client) == 0


@pytest.mark.parametrize("field", ["n", "best_of"])
@pytest.mark.parametrize("digits", [16, 4_299, 4_300])
def test_huge_sequence_count_is_the_normal_400(make_client, upstream, field, digits):
    """The longest numbers the parser accepts: times max_tokens, the estimate is too long for Python to print."""
    client = make_client(make_cfg(max_body_bytes=10_000))
    r = post_raw(client, with_extra("1").replace(b'"x": 1', f'"{field}": {"9" * digits}'.encode()))
    error = r.json()["error"]
    assert r.status_code == 400 and error["code"] == "request_exceeds_token_limit"
    assert len(error["message"]) < 300
    assert upstream.requests == [] and tokens_held(client) == 0


def test_nesting_near_the_limit_is_never_a_500(make_client):
    """Parsing and writing JSON give up at almost the same depth, so sweep across it: 200 below, 400 above."""
    client = make_client(make_cfg(max_body_bytes=100_000))
    statuses = [post_raw(client, with_extra("[" * n + "]" * n)).status_code for n in range(9_900, 10_010)]
    assert set(statuses) == {200, 400} and statuses == sorted(statuses)


def test_body_that_parses_but_cannot_be_written_is_400(client, upstream, monkeypatch):
    original = json.dumps

    def dumps(obj, **kwargs):
        if "messages" in obj:
            raise RecursionError
        return original(obj, **kwargs)
    content = original(chat()).encode()
    monkeypatch.setattr(json, "dumps", dumps)
    r = post_raw(client, content)
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_json"
    assert upstream.requests == [] and tokens_held(client) == 0


def test_accept_passes_byte_for_byte(upstream):
    """Straight through ASGI: TestClient re-encodes header values that aren't ASCII."""
    async def main():
        app = create_starlette_app(make_cfg(), transport=httpx.MockTransport(upstream.handler))
        incoming, sent = [json.dumps(chat()).encode()], []

        async def receive():
            if incoming:
                return {"type": "http.request", "body": incoming.pop(), "more_body": False}
            await asyncio.Event().wait()

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                 "method": "POST", "path": CHAT, "raw_path": CHAT.encode(), "query_string": b"", "root_path": "",
                 "scheme": "http", "client": ("test", 1), "server": ("test", 80),
                 "headers": [(b"content-type", b"application/json"), (b"accept", b"\xff"),
                             *((k.encode(), v.encode()) for k, v in auth().items())]}
        async with app.router.lifespan_context(app):
            await asyncio.wait_for(app(scope, receive, send), 5)
        return sent[0]["status"]
    assert asyncio.run(main()) == 200
    assert [v for k, v in upstream.last.headers.raw if k.lower() == b"accept"] == [b"\xff"]


def test_default_accept(client, upstream):
    del client.headers["accept"]
    assert client.post(CHAT, headers=auth(), json=chat()).status_code == 200
    assert upstream.last.headers["accept"] == "application/json"


def test_tokens_are_refunded_if_the_request_is_never_sent(client, upstream, monkeypatch, caplog):
    """Whatever stops the request from being built, a 500 for something that was never sent costs nothing."""
    caplog.set_level("INFO", logger="gateway.access")

    def fail(*args, **kwargs):
        raise UnicodeEncodeError("ascii", "\xff", 0, 1, "ordinal not in range(128)")
    monkeypatch.setattr(client.app.state.gw.clients["local"], "build_request", fail)
    r = client.post(CHAT, headers=auth(), json=chat())
    assert r.status_code == 500 and upstream.requests == []
    assert tokens_held(client) == 0
    [line] = [json.loads(rec.getMessage()) for rec in caplog.records if rec.name == "gateway.access"]
    assert line["tokens_reserved"] > 0 and line["tokens_charged"] == 0


def test_duplicate_keys_resolved_before_forwarding(client, upstream):
    # Two "model" keys: the gateway checks the one its parser keeps (the last) and forwards only that,
    # so the upstream can't see a different model than the one that was authorized.
    raw = b'{"model":"Qwen/Qwen3-8B-FP8","model":"small","messages":[]}'
    r = client.post(CHAT, headers={**auth(KEY_B), "content-type": "application/json"}, content=raw)
    assert r.status_code == 200
    assert upstream.last.content.count(b'"model"') == 1
    assert json.loads(upstream.last.content)["model"] == "Qwen/Qwen3-1.7B"


def test_upstream_down_is_502(client):
    r = client.post(CHAT, headers=auth(), json=chat("down-model"))
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_unavailable"


def test_upstream_timeout_is_504(client):
    r = client.post(CHAT, headers=auth(), json=chat("slow-model"))
    assert r.status_code == 504 and r.json()["error"]["code"] == "upstream_timeout"


def test_gateway_always_mints_request_id(client, upstream, caplog):
    # A caller-chosen id is never forwarded (vLLM uses it as its own request id, so ids could collide
    # across tenants); it is logged as client_request_id if safe to log.
    caplog.set_level("INFO", logger="gateway.access")
    r = client.post(CHAT, headers={**auth(), "x-request-id": "abc-123"}, json=chat())
    rid = r.headers["x-request-id"]
    assert rid != "abc-123" and len(rid) == 32 and upstream.last.headers["x-request-id"] == rid
    r = client.post(CHAT, headers={**auth(), "x-request-id": "bad\nid {}"}, json=chat())
    entries = [json.loads(rec.getMessage()) for rec in caplog.records]
    assert entries[0]["request_id"] == rid and entries[0]["client_request_id"] == "abc-123"
    assert "client_request_id" not in entries[1]


def test_access_log_has_no_prompt_or_key(client, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    secret_prompt = "my-secret-prompt-text"
    client.post(CHAT, headers=auth(), json=chat(messages=[{"role": "user", "content": secret_prompt}]))
    client.post(CHAT, headers=auth("sk-gw-wrong-key"), json=chat())
    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert secret_prompt not in logs and KEY_A not in logs and "sk-gw-wrong-key" not in logs
    entries = [json.loads(line) for line in logs.splitlines()]
    assert entries[0]["tenant"] == "team-a" and entries[0]["status"] == 200
    assert entries[1]["status"] == 401 and "tenant" not in entries[1]


def test_wrong_method(client):
    assert client.get(CHAT, headers=auth()).status_code == 405
