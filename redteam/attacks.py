"""Requests that an ordinary HTTP client won't send, and a model server that notices when it is abandoned."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from types import SimpleNamespace

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from tests.conftest import KEY_A, USAGE, make_cfg

CHAT = "/v1/chat/completions"
MODEL = "Qwen/Qwen3-8B-FP8"


def bearer(key: str) -> dict[str, str]:
    return {"authorization": f"Bearer {key}"}


def chat(content="hi", model="small", **extra) -> dict:
    return {"model": model, "messages": [{"role": "user", "content": content}], **extra}


class Raw:
    """A response to `send_raw`, with the parts of httpx's that the harness uses."""

    def __init__(self, messages: list[dict], body_reads: int) -> None:
        self.status_code = messages[0]["status"] if messages else None
        self.content = b"".join(m.get("body", b"") for m in messages)
        self.body_reads = body_reads  # how often the gateway asked for (more of) the request body

    def json(self):
        return json.loads(self.content)


def send_raw(client, headers: list[tuple[bytes, bytes]], body: bytes | dict = b"", *, path=CHAT, method="POST",
             leaves=False) -> Raw:
    """One request to the running app exactly as given: header bytes and path aren't normalized. With `leaves`, the
    client is gone by the time the response starts."""
    payload = json.dumps(body).encode() if isinstance(body, dict) else body
    messages, reads = [], 0

    async def receive():
        nonlocal reads
        reads += 1
        if reads == 1:
            return {"type": "http.request", "body": payload, "more_body": False}
        if not leaves:
            await asyncio.sleep(3600)  # still connected; cancelled when the response is complete
        return {"type": "http.disconnect"}

    async def send(message):
        await asyncio.sleep(0.01 if leaves else 0)
        messages.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
             "method": method, "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "scheme": "http", "client": ("test", 1), "server": ("test", 80),
             "headers": [(b"content-type", b"application/json"), *headers]}
    client.portal.call(client.app, scope, receive, send)
    return Raw(messages, reads)


# ---------------------------------------------------------------- real sockets

def model_server(*, steps: int, interval: float) -> tuple[Starlette, SimpleNamespace]:
    """A model server that takes `steps` x `interval` seconds per answer and, like vLLM, stops when its client is
    gone. Also an MCP server whose tools take as long. Returns the app and what has happened to its last request."""
    seen = SimpleNamespace(started=False, cancelled=False, finished=False, steps=0)

    async def answer(request: Request):
        body = await request.json()
        seen.started = True
        if not body.get("stream"):
            for _ in range(steps):
                if await request.is_disconnected():
                    seen.cancelled = True
                    return JSONResponse({})
                await asyncio.sleep(interval)
                seen.steps += 1
            seen.finished = True
            return JSONResponse({"choices": [{"message": {"role": "assistant", "content": "done"}}], "usage": USAGE})

        async def events():
            try:
                for _ in range(steps):
                    # Longer than the gateway's holdback, so that text reaches the client at once.
                    yield f"data: {json.dumps({'choices': [{'delta': {'content': 'word ' * 100}}]})}\n\n"
                    await asyncio.sleep(interval)
                    seen.steps += 1
                seen.finished = True
            finally:
                seen.cancelled = not seen.finished
        return StreamingResponse(events(), media_type="text/event-stream")
    return Starlette(routes=[Route(path, answer, methods=["POST"]) for path in (CHAT, "/mcp")]), seen


def cfg_for(port: int, **overrides):
    """The test config with every upstream at a local port."""
    return make_cfg(upstreams={name: {"base_url": f"http://127.0.0.1:{port}"} for name in make_cfg().upstreams},
                    **overrides)


def open_request(port: int, body: dict | bytes, *, declared: int | None = None, key: str = KEY_A,
                 path: str = CHAT, headers: dict[str, str] = {}) -> socket.socket:
    """Send a request over a socket of its own and return the socket, without waiting for an answer."""
    payload = json.dumps(body).encode() if isinstance(body, dict) else body
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(f"POST {path} HTTP/1.1\r\nhost: gateway\r\ncontent-type: application/json\r\n"
              f"authorization: Bearer {key}\r\ncontent-length: {declared or len(payload)}\r\n"
              f"{''.join(f'{k}: {v}{chr(13)}{chr(10)}' for k, v in headers.items())}\r\n".encode() + payload)
    return s


def trickle(s: socket.socket, stop: threading.Event, seconds: float = 0.05) -> None:
    """Keep a connection busy with one byte at a time, until `stop` or until it is closed."""
    def run():
        while not stop.wait(seconds):
            try:
                s.sendall(b" ")
            except OSError:
                return
    threading.Thread(target=run, daemon=True).start()


def read_to_end(s: socket.socket, timeout: float) -> tuple[bytes, bool]:
    """What arrives until the other side closes the connection, and whether it did within `timeout` seconds."""
    received, deadline = b"", time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        s.settimeout(left)
        try:
            if not (part := s.recv(65_536)):
                return received, True
            received += part
        except TimeoutError:
            break
        except ConnectionResetError:  # closed, with some of our bytes unread
            return received, True
    return received, False
