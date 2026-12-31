"""Answers sent before the request's body has been read (gateway/early_answers.py)."""
import json
import socket
import time

import httpx
import pytest

from gateway.app import create_app
from gateway.asgi import create_starlette_app

from .conftest import KEY_A, make_cfg

CHAT = "/v1/chat/completions"
H = {"authorization": f"Bearer {KEY_A}"}
BODY = {"model": "small", "messages": [{"role": "user", "content": "hi"}]}


@pytest.fixture(params=[create_app, create_starlette_app], ids=["fastapi", "starlette"])
def port(serve, upstream, request):
    return serve(request.param(make_cfg(), transport=httpx.MockTransport(upstream.handler)))


@pytest.mark.parametrize("size", [100, 1_000_000, 3_000_000])
def test_a_client_that_is_still_sending_gets_the_answer(port, size):
    for _ in range(20):  # without reading the rest first, some of these ended in a connection error
        with httpx.Client(trust_env=False, timeout=5) as c:
            r = c.post(f"http://127.0.0.1:{port}{CHAT}", content=b"x" * size, headers={"content-type": "application/json"})
        assert r.status_code == 401 and r.headers["connection"] == "close" and r.json()["error"]["code"] == "missing_api_key"


def test_the_answer_comes_at_once_and_the_connection_ends_soon(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"POST {CHAT} HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\nab".encode())
        t0, answer = time.perf_counter(), b""
        while not answer.endswith(b"}"):
            answer += s.recv(4096)
        assert time.perf_counter() - t0 < 0.5
        assert s.recv(4096) == b"" and 0.8 < time.perf_counter() - t0 < 3


def test_other_answers_keep_the_connection(client):
    for r in (client.post(CHAT, headers=H, json=BODY), client.post(CHAT, headers=H, json={**BODY, "model": "nope"}),
              client.post(CHAT, headers=H, json={**BODY, "stream": True}), client.get("/healthz"),
              client.get("/v1/models"), client.post(CHAT, headers={**H, "content-type": "application/json"}, content=b"")):
        assert "connection" not in r.headers, (r.status_code, r.request.url)


def test_early_answers_say_close(client):
    for r in (client.post(CHAT, json=BODY), client.post("/v1/embeddings", json=BODY), client.post("/healthz", json=BODY),
              client.post(CHAT, headers=H, content=json.dumps(BODY)), client.post("/mcp/tools", json=BODY)):
        assert r.status_code >= 400 and r.headers["connection"] == "close", (r.status_code, r.request.url)
