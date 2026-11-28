import importlib.util
import json

import httpx
import pytest
from starlette.testclient import TestClient

from gateway.auth import hash_key
from gateway.config import GatewayConfig

KEY_A = "sk-gw-tenant-a-test-key-0000000000000000000000"
KEY_B = "sk-gw-tenant-b-test-key-1111111111111111111111"


def make_cfg(**overrides) -> GatewayConfig:
    raw = {
        "max_body_bytes": 4096,
        "upstreams": {
            "local": {"base_url": "http://vllm:8000"},
            "down": {"base_url": "http://down:8000"},
            "slow": {"base_url": "http://slow:8000"},
        },
        "models": {
            "Qwen/Qwen3-8B-FP8": {"upstream": "local"},
            "small": {"upstream": "local", "upstream_model": "Qwen/Qwen3-1.7B"},
            "down-model": {"upstream": "down"},
            "slow-model": {"upstream": "slow"},
        },
        "tenants": [
            {"name": "team-a", "key_sha256": [hash_key(KEY_A)],
             "models": ["Qwen/Qwen3-8B-FP8", "small", "down-model", "slow-model"]},
            {"name": "team-b", "key_sha256": [hash_key(KEY_B)], "models": ["small"]},
        ],
    }
    raw.update(overrides)
    return GatewayConfig.model_validate(raw)


class FakeUpstream:
    """Stands in for vLLM: records what it received and answers like the OpenAI API."""

    def __init__(self):
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        if host == "down":
            raise httpx.ConnectError("connection refused", request=request)
        if host == "slow":
            raise httpx.ReadTimeout("read timed out", request=request)
        body = json.loads(request.content)
        if body.get("stream"):
            sse = "".join(f'data: {{"choices":[{{"delta":{{"content":"{w}"}}}}]}}\n\n' for w in ("Hel", "lo"))
            sse += "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream", "server": "uvicorn"},
                                  content=sse.encode())
        return httpx.Response(200, headers={"server": "uvicorn"},
                              json={"object": "chat.completion", "model": body["model"],
                                    "choices": [{"message": {"role": "assistant", "content": "Hello"}}],
                                    "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}})

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


FRAMEWORKS = ["starlette"]
if importlib.util.find_spec("fastapi"):
    FRAMEWORKS.append("fastapi")


@pytest.fixture
def upstream():
    return FakeUpstream()


@pytest.fixture(params=FRAMEWORKS)
def client(request, upstream):
    cfg = make_cfg()
    transport = httpx.MockTransport(upstream.handler)
    if request.param == "fastapi":
        from gateway.app import create_app
        app = create_app(cfg, transport=transport)
    else:
        from gateway.asgi import create_starlette_app
        app = create_starlette_app(cfg, transport=transport)
    with TestClient(app) as c:
        yield c
