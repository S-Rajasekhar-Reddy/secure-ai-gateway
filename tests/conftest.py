import importlib.util
import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from starlette.testclient import TestClient

from gateway.auth import hash_key
from gateway.config import GatewayConfig

KEY_A = "sk-gw-tenant-a-test-key-0000000000000000000000"
KEY_B = "sk-gw-tenant-b-test-key-1111111111111111111111"


def make_cfg(**overrides) -> GatewayConfig:
    raw = {
        "max_body_bytes": 4096,
        # High enough that only the rate-limit tests ever hit them.
        "default_limits": {"requests_per_minute": 10_000, "tokens_per_minute": 10_000_000},
        "upstreams": {
            "local": {"base_url": "http://vllm:8000"},
            "down": {"base_url": "http://down:8000"},
            "slow": {"base_url": "http://slow:8000"},
            "err500": {"base_url": "http://err500:8000"},
            "err401": {"base_url": "http://err401:8000"},
            "err400": {"base_url": "http://err400:8000"},
        },
        "models": {
            "Qwen/Qwen3-8B-FP8": {"upstream": "local"},
            "small": {"upstream": "local", "upstream_model": "Qwen/Qwen3-1.7B"},
            "down-model": {"upstream": "down"},
            "slow-model": {"upstream": "slow"},
            "err500-model": {"upstream": "err500"},
            "err401-model": {"upstream": "err401"},
            "err400-model": {"upstream": "err400"},
        },
        "tenants": [
            {"name": "team-a", "key_sha256": [hash_key(KEY_A)],
             "models": ["Qwen/Qwen3-8B-FP8", "small", "down-model", "slow-model",
                        "err500-model", "err401-model", "err400-model"]},
            {"name": "team-b", "key_sha256": [hash_key(KEY_B)], "models": ["small"]},
        ],
    }
    raw.update(overrides)
    return GatewayConfig.model_validate(raw)


USAGE = {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}


class FakeUpstream:
    """Stands in for vLLM: records what it received and answers like the OpenAI API.
    Every successful response reports USAGE (total 7 tokens)."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.reply = "Hello"        # what the fake model generates
        self.chunk = 3              # streamed in pieces of this many characters
        self.field = "content"      # or "reasoning_content"
        self.raw_reply: bytes | None = None  # if set, returned as-is (e.g. a non-JSON 200)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        if host == "down":
            raise httpx.ConnectError("connection refused", request=request)
        if host == "slow":
            raise httpx.ReadTimeout("read timed out", request=request)
        if host == "err500":
            return httpx.Response(500, json={"object": "error", "type": "InternalServerError",
                                             "message": "CUDA out of memory at /opt/vllm/worker.py:812"})
        if host == "err401":
            return httpx.Response(401, json={"error": "Unauthorized"})
        if host == "err400":
            return httpx.Response(400, json={"object": "error", "type": "BadRequestError",
                                             "message": "temperature must be non-negative"})
        body = json.loads(request.content)
        if self.raw_reply is not None:
            return httpx.Response(200, headers={"content-type": "application/json"}, content=self.raw_reply)
        chat = request.url.path.endswith("/chat/completions")
        if body.get("stream"):
            pieces = [self.reply[i:i + self.chunk] for i in range(0, len(self.reply), self.chunk)]
            if chat:
                events = [{"object": "chat.completion.chunk", "choices": [{"delta": {self.field: w}}]} for w in pieces]
            else:
                events = [{"object": "text_completion", "choices": [{"text": w}]} for w in pieces]
            sse = "".join(f"data: {json.dumps(e)}\n\n" for e in events)
            if (body.get("stream_options") or {}).get("include_usage"):
                sse += "data: " + json.dumps({"choices": [], "usage": USAGE}) + "\n\n"
            sse += "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream", "server": "uvicorn"},
                                  content=sse.encode())
        if not chat:
            return httpx.Response(200, json={"object": "text_completion", "model": body["model"],
                                             "choices": [{"text": self.reply}], "usage": USAGE})
        return httpx.Response(200, headers={"server": "uvicorn"},
                              json={"object": "chat.completion", "model": body["model"],
                                    "choices": [{"message": {"role": "assistant", self.field: self.reply}}],
                                    "usage": USAGE})

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


FRAMEWORKS = ["starlette"]
if importlib.util.find_spec("fastapi"):
    FRAMEWORKS.append("fastapi")


@pytest.fixture
def upstream():
    return FakeUpstream()


class Clock:
    """A clock the rate-limit tests move by hand."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(params=FRAMEWORKS)
def framework(request):
    return request.param


@pytest.fixture
def make_client(framework, upstream):
    """make_client(cfg=None, backend=None, span_exporter=None) -> TestClient, closed at the end of the test."""
    opened = []

    def make(cfg=None, backend=None, span_exporter=None):
        cfg = cfg or make_cfg()
        transport = httpx.MockTransport(upstream.handler)
        if framework == "fastapi":
            from gateway.app import create_app
            app = create_app(cfg, transport=transport, limiter_backend=backend, span_exporter=span_exporter)
        else:
            from gateway.asgi import create_starlette_app
            app = create_starlette_app(cfg, transport=transport, limiter_backend=backend,
                                       span_exporter=span_exporter)
        c = TestClient(app, raise_server_exceptions=False)
        c.__enter__()
        opened.append(c)
        return c

    yield make
    for c in opened:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture
def serve():
    """serve(app) -> port: the app on a real uvicorn, in a thread."""
    running = []

    def start(app):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", timeout_graceful_shutdown=2))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        running.append((server, thread))
        deadline = time.monotonic() + 5
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        return sock.getsockname()[1]
    yield start
    for server, thread in reversed(running):
        server.should_exit = True
        thread.join(5)


@pytest.fixture(scope="session")
def redis_port():
    """A throwaway redis-server for the session (skipped if redis-server isn't installed)."""
    import shutil
    import subprocess

    exe = shutil.which("redis-server")
    if not exe:
        pytest.skip("redis-server not installed")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([exe, "--port", str(port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    else:
        proc.kill()
        pytest.skip("redis-server did not start")
    yield port
    proc.terminate()
    proc.wait(timeout=5)


@pytest.fixture
def mini_redis(redis_port):
    import asyncio

    from .miniredis import MiniRedis
    r = MiniRedis(port=redis_port)
    asyncio.run(r.execute("FLUSHALL"))
    return r
