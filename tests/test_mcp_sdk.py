"""The MCP proxy between the official SDK's client and server, over real connections."""
import asyncio
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")

import httpx2  # noqa: E402
from mcp import Client, MCPError  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402

from gateway.asgi import create_starlette_app  # noqa: E402

from .conftest import KEY_A, KEY_B, make_cfg  # noqa: E402
from .test_mcp import events  # noqa: E402

ROOT = Path(__file__).parent.parent
LIMITED = {"allow": ["echo", "add", "count", "fail", "region_status", "read_*"],
           "deny": ["read_secret*", "delete_*"]}


def run(script, *args, **env):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], capture_output=True, text=True,
                          timeout=60, env={**os.environ, **env})


def load(path):
    spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def demo_app():
    return load("deploy/mcp-demo/server.py").create_app()


@pytest.fixture
def mcp_check(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))  # it imports trace_check
    return load("scripts/mcp_check.py")


def test_both_images_have_the_same_base():
    ours, demo = (re.findall(r"^FROM (.+)$", (ROOT / f).read_text(), re.M) for f in ("Dockerfile",
                                                                                   "deploy/mcp-demo/Dockerfile"))
    assert ours == demo and len(ours) == 1 and "@sha256:" in ours[0]


def test_live_check(serve, tmp_path, mcp_check):
    base = make_cfg().model_dump()
    base["mcp"] = {"servers": {"demo-tools": {"url": f"http://127.0.0.1:{serve(demo_app())}/mcp"}}}
    base["tenants"][0]["mcp"] = {"demo-tools": {"tools": {"allow": ["*"]}}}
    base["tenants"][1]["mcp"] = {"demo-tools": {"tools": LIMITED}}
    base["audit"] = {"directory": str(tmp_path)}
    port = serve(create_starlette_app(make_cfg(**base), span_exporter=InMemorySpanExporter()))

    seen = tmp_path / "requests"
    done = run("live_check_mcp.py", GATEWAY_URL=f"http://127.0.0.1:{port}/mcp", GATEWAY_KEY=KEY_A,
               GATEWAY_KEY_LIMITED=KEY_B, REQUESTS_FILE=str(seen))
    print(done.stdout, done.stderr)
    assert done.returncode == 0

    log = events(tmp_path)
    denied = [(e["tenant"], e["server"], e.get("tool"), e["tool_rule"]) for e in log if e.get("reason") == "tool_denied"]
    # No rule names no_such_tool (team-a's `*` doesn't count), so it is only in the log as a hash.
    assert denied == [("team-b", "demo-tools", "delete_everything", "deny:delete_*"),
                      ("team-b", "demo-tools", "read_secret_note", "deny:read_secret*"),
                      ("team-b", "demo-tools", None, "default")]
    outcomes = {e["tool"]: e["tool_outcome"] for e in log if "tool_outcome" in e}
    assert outcomes["fail"] == "is_error" and outcomes["echo"] == outcomes["count"] == "ok"
    assert any(e["stream"] for e in log if e.get("tool") == "count" and e["event"] == "request.completed")
    checked = run("verify_audit.py", str(tmp_path))
    assert checked.returncode == 0, checked.stdout

    # The audit half of `make mcp-check-k3s`, on this log and on ones that must fail.
    requests = [json.loads(line) for line in seen.read_text().splitlines()]
    [audit_file] = tmp_path.glob("audit-*.jsonl")
    text = audit_file.read_text()

    def failed(log):
        return [what for what, ok, _ in mcp_check.check_audit(requests, log, {"full": "team-a", "limited": "team-b"})
                if not ok]
    assert failed(text) == []
    assert failed(text.replace("deny:delete_*", "default")) == ["audit: the denied call, with tool and rule"]
    assert failed(text.replace('"event":"mcp.tool.allowed"', '"event":"x"')) == [
        "audit: the same tool allowed for the other tenant"]
    assert failed(text.replace('"tools_hidden":2', '"tools_hidden":0')) == [
        "audit: the filtered list, hidden tools counted"]
    assert len(failed(text.replace('"tool_ref":"unlisted"', '"tool":"no_such_tool"'))) == 2


def test_check_trace(mcp_check):
    def trace(*steps, root_parent="", trace_id="t", outcome="relayed"):
        root = {"name": "gateway.request", "id": "r", "parent": root_parent, "trace": trace_id,
                "attributes": {"mcp.method.name": "tools/call", "gateway.outcome": outcome}}
        return [root, *({"name": s, "id": s, "parent": "r", "trace": trace_id, "attributes": {}} for s in steps)]

    def failed(spans, forwarded):
        return [what for what, ok, _ in mcp_check.check_trace(spans, trace_id="t", forwarded=forwarded) if not ok]
    steps = ("auth", "ratelimit.requests", "mcp.check")
    assert failed(trace(*steps, "upstream"), True) == []
    assert failed(trace(*steps, outcome="refused"), False) == []
    assert failed(trace(*steps, "upstream", outcome="refused"), False) == ["its steps have no upstream"]
    assert failed(trace(*steps), True) == ["its steps include upstream"]
    assert failed(trace(*steps, "upstream", trace_id="other"), True) == ["one trace, the one named by x-trace-id"]
    assert failed(trace(*steps, "upstream", root_parent="x"), True) == ["one gateway.request, with no parent"]
    assert failed([], True) == ["one trace, the one named by x-trace-id", "one gateway.request, with no parent"]


class BrokenBackend:
    async def take(self, *args):
        raise ConnectionError("no Redis")

    async def aclose(self):
        pass


async def shown_by_client(url, headers, mode):
    """The JSON-RPC error a program using the SDK gets from its first request."""
    async with httpx2.AsyncClient(headers=headers, timeout=10) as http:
        try:
            async with Client(streamable_http_client(url, http_client=http), mode=mode) as client:
                await client.list_tools()
        except Exception as e:  # the SDK wraps it in exception groups, one per task group
            while isinstance(e, BaseExceptionGroup):
                [e] = e.exceptions
            assert isinstance(e, MCPError), repr(e)
            return e.code, e.message, (e.error.data or {}).get("error")


GATEWAY_ERRORS = {
    401: (-31401, "Invalid API key.", "invalid_api_key"),
    403: (-31403, "This Origin may not call the MCP endpoint.", "origin_not_allowed"),
    404: (-31404, "This MCP server does not exist or is not available to this key.", "mcp_server_not_found"),
    429: (-31429, "Rate limit reached for requests per minute (1). Retry after", "requests_rate_limit_exceeded"),
    502: (-31502, "The MCP server is unavailable.", "upstream_unavailable"),
    503: (-31503, "Rate limiting is temporarily unavailable; retry shortly.", "rate_limiter_unavailable"),
}


@pytest.mark.parametrize("mode", ["2026-07-28", "auto"])
@pytest.mark.parametrize("status", GATEWAY_ERRORS)
def test_what_the_sdk_client_shows(serve, status, mode):
    base = make_cfg().model_dump()
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    base["mcp"] = {"servers": {"demo-tools": {"url": f"http://127.0.0.1:{closed}/mcp"}}}
    base["tenants"][0]["mcp"] = {"demo-tools": {}}
    if status == 429:
        base["default_limits"]["requests_per_minute"] = 1
    port = serve(create_starlette_app(make_cfg(**base), limiter_backend=BrokenBackend() if status == 503 else None))
    url = f"http://127.0.0.1:{port}/mcp/" + ("nope" if status == 404 else "demo-tools")
    headers = {"authorization": f"Bearer {'sk-gw-wrong' if status == 401 else KEY_A}"}
    if status == 403:
        headers["origin"] = "https://evil.example"
    if status == 429:
        httpx2.post(url, headers=headers)  # the one request this minute
    code, message, name = asyncio.run(shown_by_client(url, headers, mode))
    print(status, mode, code, message, name)
    if (status, mode) == (502, "auto"):
        # The SDK takes any error on its first request for an older server and tries that handshake, whose error
        # hides the 502 (docs/design.md, Error bodies).
        assert (code, name) == (-32020, None) and message.startswith("Missing MCP-Protocol-Version header")
        return
    want = GATEWAY_ERRORS[status]
    assert (code, name) == (want[0], want[2]) and message.startswith(want[1])
