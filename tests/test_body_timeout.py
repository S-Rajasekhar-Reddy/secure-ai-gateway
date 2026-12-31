"""The deadline for reading a request body. Over real sockets, because the connection has to be closed too."""
import json
import logging
import socket
import threading
import time

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import ValidationError

from gateway.asgi import create_starlette_app

from .conftest import KEY_A, make_cfg
from .test_mcp import events, mcp_cfg

CHAT = "/v1/chat/completions"
PATHS = [CHAT, "/v1/completions", "/mcp/tools"]
TIMEOUT = 0.4


@pytest.fixture
def slow_client(serve, upstream, tmp_path):
    """send(path, first bytes, drip=) -> (response head as lines, body, seconds until the connection was closed)."""
    spans = InMemorySpanExporter()
    cfg = mcp_cfg(tmp_path, limits={"body_read_timeout_seconds": TIMEOUT})
    port = serve(create_starlette_app(cfg, transport=httpx.MockTransport(upstream.handler), span_exporter=spans))

    def send(path: str, first: bytes, *, drip: bool, declared: int = 1000):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            t0 = time.monotonic()
            s.sendall(f"POST {path} HTTP/1.1\r\nhost: gateway\r\ncontent-type: application/json\r\n"
                      f"authorization: Bearer {KEY_A}\r\ncontent-length: {declared}\r\n\r\n".encode() + first)
            stop = threading.Event()

            def trickle():
                while not stop.wait(0.05):
                    try:
                        s.sendall(b" ")
                    except OSError:
                        return
            if drip:
                threading.Thread(target=trickle, daemon=True).start()
            received = b""
            try:
                while part := s.recv(65_536):
                    received += part
            except ConnectionResetError:
                pass  # closed, with some of our bytes unread
            finally:
                stop.set()
            head, _, body = received.partition(b"\r\n\r\n")
            return head.decode().lower().split("\r\n"), json.loads(body), time.monotonic() - t0
    send.spans = spans
    return send


@pytest.mark.parametrize("drip", [False, True], ids=["silent", "dripping"])
@pytest.mark.parametrize("path", PATHS)
def test_unfinished_body_is_a_408(slow_client, upstream, tmp_path, caplog, path, drip):
    caplog.set_level(logging.INFO, logger="gateway.access")
    head, body, seconds = slow_client(path, b'{"model": ', drip=drip)
    assert head[0].startswith("http/1.1 408") and "connection: close" in head
    # At least the deadline, less some tolerance: uvloop's timers can fire up to a millisecond early (CI saw 0.39998 s).
    # At most 3 s: uvicorn alone would keep a silent connection for 5 s more.
    assert TIMEOUT - 0.05 <= seconds < 3
    if path.startswith("/mcp"):
        assert body["id"] is None and body["error"]["code"] == -31408
        assert body["error"]["data"]["error"] == "body_read_timeout"
        denied = {"event": "mcp.denied", "reason": "bad_request", "error": "body_read_timeout"}
    else:
        assert body["error"]["code"] == "body_read_timeout" and body["error"]["type"] == "invalid_request_error"
        denied = {"event": "request.denied", "reason": "body_read_timeout"}
    assert upstream.requests == []
    first, last = events(tmp_path)
    assert denied.items() <= first.items() and first["decision"] == "deny" and first["tenant"] == "team-a"
    assert (last["event"], last["status"], last["decision"], last["reason"]) == (
        "request.completed", 408, "deny", "body_read_timeout")
    assert "tokens_reserved" not in last  # nothing to settle: the estimate comes after the body
    root = next(s for s in slow_client.spans.get_finished_spans() if s.name == "gateway.request")
    assert root.attributes["http.response.status_code"] == 408


def test_slow_body_within_the_deadline_is_served(serve, upstream):
    port = serve(create_starlette_app(make_cfg(limits={"body_read_timeout_seconds": 5}),
                                      transport=httpx.MockTransport(upstream.handler)))

    def pieces():
        text = json.dumps({"model": "small", "messages": [{"role": "user", "content": "hi"}]}).encode()
        for i in range(0, len(text), 10):
            yield text[i:i + 10]
            time.sleep(0.02)
    r = httpx.post(f"http://127.0.0.1:{port}{CHAT}", content=pieces(), timeout=10,
                   headers={"authorization": f"Bearer {KEY_A}", "content-type": "application/json"})
    assert r.status_code == 200 and len(upstream.requests) == 1


def test_deadline_ends_with_the_body(make_client, upstream):
    """It is for the upload only: an answer may take longer."""
    def slow(request):
        time.sleep(0.3)
        return httpx.Response(200, json={"choices": [], "usage": {"total_tokens": 1}})
    upstream.handler = slow
    client = make_client(make_cfg(limits={"body_read_timeout_seconds": 0.1}))
    r = client.post(CHAT, json={"model": "small", "messages": []}, headers={"authorization": f"Bearer {KEY_A}"})
    assert r.status_code == 200


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), "soon", None])
def test_bad_timeout_is_refused(bad):
    with pytest.raises(ValidationError):
        make_cfg(limits={"body_read_timeout_seconds": bad})


def test_default_timeout():
    assert make_cfg().limits.body_read_timeout_seconds == 30
