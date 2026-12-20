import json

import pytest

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
