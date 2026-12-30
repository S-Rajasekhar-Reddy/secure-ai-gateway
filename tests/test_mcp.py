"""The MCP proxy: who may call what, the header-body check, forwarding, SSE pass-through and the audit trail."""
import asyncio
import base64
import json
import logging
import random
import threading
import time

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.responses import StreamingResponse
from starlette.routing import Route

from gateway.asgi import create_starlette_app
from gateway.mcp import METHODS, decode_header_value, encode_header_value

from .conftest import KEY_A, KEY_B, FakeUpstream, make_cfg

V = "2026-07-28"
VKEY = "io.modelcontextprotocol/protocolVersion"
ORIGIN = "https://app.example.com"
SERVERS = {"tools": {"url": "http://mcp-ok:9000/mcp"}, "other": {"url": "http://mcp-ok:9000/other/mcp"},
           **{n: {"url": f"http://mcp-{n}:9000/mcp"} for n in ("down", "slow", "err500", "err401", "redirect", "html",
                                                              "err404", "err429html")}}


def mcp_cfg(tmp_path=None, *, methods=None, servers=SERVERS, tools=None, **overrides):
    """team-a may use every server but `other`; team-b may use none. Tool rules: tests/test_mcp_tools.py."""
    base = make_cfg().model_dump()
    access = {"methods": methods or ["server/discover", "tools/list", "tools/call", "resources/read", "prompts/get"],
              "tools": tools or {"allow": ["echo", "endless", "secret_*"]}}
    base["tenants"][0]["mcp"] = {n: access for n in servers if n != "other"}
    base["mcp"] = {"servers": servers, "allowed_origins": [ORIGIN]}
    if tmp_path is not None:
        base["audit"] = {"directory": str(tmp_path)}
    base.update(overrides)
    return make_cfg(**base)


def rpc(method="tools/list", params=None, *, id=1, version=V, **top):
    params = dict(params or {})
    if version is not None:
        params["_meta"] = {VKEY: version, "io.modelcontextprotocol/clientCapabilities": {}}
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": params, **top}


def call(name="echo", **arguments):
    return rpc("tools/call", {"name": name, "arguments": arguments})


def hdrs(body=None, *, key=KEY_A, name=None, **changes):
    """The headers a correct client sends for `body`; `changes` replace or (None) remove one, `_` for `-`."""
    body = body or rpc()
    h = {"authorization": f"Bearer {key}", "content-type": "application/json",
         "accept": "application/json, text/event-stream", "mcp-protocol-version": V, "mcp-method": body["method"]}
    field = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}.get(body["method"])
    if name is not None or field:
        h["mcp-name"] = name if name is not None else body["params"][field]
    for k, v in changes.items():
        h[k.replace("_", "-")] = v
    return {k: v for k, v in h.items() if v is not None}


class FakeMCP:
    """Stands in for MCP servers, told apart by host name. Records what it was sent."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.sse: list[bytes] | None = None

    def handler(self, request):
        self.requests.append(request)
        host = request.url.host.removeprefix("mcp-")
        if host == "down":
            raise httpx.ConnectError("refused", request=request)
        if host == "slow":
            raise httpx.ReadTimeout("slow", request=request)
        if host == "redirect":
            return httpx.Response(307, headers={"location": "http://elsewhere/mcp"})
        if host == "html":
            return httpx.Response(200, html="<h1>not MCP</h1>")
        if host == "err429html":
            return httpx.Response(429, html="<h1>slow down</h1>")
        if host == "err404":
            return httpx.Response(404, json={"jsonrpc": "2.0", "id": 1,
                                             "error": {"code": -32601, "message": "Method not found"}})
        if host.startswith("err"):
            return httpx.Response(int(host[3:]), json={"detail": "/srv/tools/server.py line 3"})
        if self.sse is not None:
            async def parts():
                for p in self.sse:
                    yield p
            return httpx.Response(200, headers={"content-type": "text/event-stream", "cache-control": "no-cache",
                                                "x-accel-buffering": "no", "mcp-session-id": "s1"}, content=parts())
        body = json.loads(request.content)
        result = {"tools": [{"name": "echo"}]} if body["method"] == "tools/list" else {"ok": True}
        return httpx.Response(200, headers={"server": "fake"},
                              json={"jsonrpc": "2.0", "id": body["id"], "result": {"resultType": "complete", **result}})

    @property
    def last(self):
        return self.requests[-1]


class FakeBoth(FakeMCP):
    """A model server and MCP servers, for tests that send both kinds of request."""

    def handler(self, request):
        if request.url.host.startswith("mcp-"):
            return super().handler(request)
        self.requests.append(request)
        return FakeUpstream().handler(request)


@pytest.fixture
def upstream():  # what make_client puts behind the gateway
    return FakeMCP()


def post(client, body, headers=None, server="tools"):
    content = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return client.post(f"/mcp/{server}", content=content, headers=headers if headers is not None else hdrs(body))


def events(tmp_path):
    return [json.loads(line) for f in tmp_path.glob("audit-*.jsonl") for line in f.read_text().splitlines()][1:]


@pytest.fixture
def mcp(make_client, upstream, tmp_path):
    return make_client(mcp_cfg(tmp_path))


def check_refused(r, upstream, tmp_path, status, reason, rpc_code=None):
    """Refused with this status, nothing forwarded, and a denial plus the end of the request in the audit log."""
    assert r.status_code == status, r.text
    assert upstream.requests == []
    if r.request.method != "HEAD":
        assert r.json()["jsonrpc"] == "2.0" and r.json()["error"]["code"] == (rpc_code or -31000 - status)
    denied, completed = events(tmp_path)[-2:]
    assert (denied["event"], denied["decision"], denied["reason"]) == ("mcp.denied", "deny", reason)
    assert completed["event"] == "request.completed"
    assert (completed["decision"], completed["outcome"], completed["status"]) == ("deny", "refused", status)
    assert denied["request_id"] == completed["request_id"] == r.headers["x-request-id"]
    return denied


# ---------------------------------------------------------------- forwarding

def test_json_request_and_response(mcp, upstream, tmp_path):
    r = post(mcp, rpc(id="abc"))
    assert r.status_code == 200 and r.json()["id"] == "abc" and r.json()["result"]["tools"] == [{"name": "echo"}]
    assert "server" not in r.headers and "x-ratelimit-limit-requests" in r.headers
    assert str(upstream.last.url) == "http://mcp-ok:9000/mcp"
    assert json.loads(upstream.last.content) == rpc(id="abc")
    [listed, e] = events(tmp_path)
    assert listed["event"] == "mcp.tools.listed"
    assert (e["event"], e["decision"], e["outcome"], e["server"], e["method"], e["tenant"], e["status"]) == (
        "request.completed", "allow", "relayed", "tools", "tools/list", "team-a", 200)
    assert e["path"] == "/mcp/{server}" and "reason" not in e


def test_upstream_headers_are_rebuilt(make_client, upstream, monkeypatch):
    monkeypatch.setenv("TOOLS_KEY", "upstream-credential")
    servers = {"tools": {"url": "http://mcp-ok:9000/mcp", "api_key_env": "TOOLS_KEY"}}
    client = make_client(mcp_cfg(servers=servers))
    h = hdrs(call(), cookie="a=b", mcp_session_id="s", last_event_id="7", x_secret="x",
             traceparent="00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    assert post(client, call(), h).status_code == 200
    sent = upstream.last.headers
    assert sent["authorization"] == "Bearer upstream-credential"
    assert (sent["mcp-protocol-version"], sent["mcp-method"], sent["mcp-name"]) == (V, "tools/call", "echo")
    assert sent["accept"] == h["accept"]
    assert not {"cookie", "mcp-session-id", "last-event-id", "x-secret", "traceparent", "origin"} & set(sent)
    assert KEY_A not in str(sent.raw)


def test_missing_upstream_credential_stops_the_start(make_client):
    with pytest.raises(RuntimeError, match="NOT_SET_ANYWHERE"):
        make_client(mcp_cfg(servers={"tools": {"url": "http://x/mcp", "api_key_env": "NOT_SET_ANYWHERE"}}))


def test_param_headers_pass_unchanged(mcp, upstream):
    params = [("Mcp-Param-Region", "=?base64?SGVsbG8sIOS4lueVjA==?="), 
              ("mcp-param-twice", "1"), ("mcp-param-twice", "2")]
    assert post(mcp, call(), [*hdrs(call()).items(), *params]).status_code == 200
    got = [(k.lower(), v) for k, v in upstream.last.headers.raw if k.lower().startswith(b"mcp-param-")]
    assert got == [(k.lower().encode(), v.encode()) for k, v in params]


def test_mcp_name_is_not_forwarded_where_it_has_no_meaning(mcp, upstream):
    assert post(mcp, rpc(), hdrs(name="delete_everything")).status_code == 200
    assert "mcp-name" not in upstream.last.headers


def test_traceparent_names_the_upstream_span(make_client, upstream):
    spans = InMemorySpanExporter()
    r = post(make_client(mcp_cfg(), span_exporter=spans), call("secret_tool_name", text="secret argument"))
    by_name = {s.name: s for s in spans.get_finished_spans()}
    assert {"gateway.request", "auth", "ratelimit.requests", "mcp.check", "upstream"} == set(by_name)
    ctx = by_name["upstream"].context
    assert upstream.last.headers["traceparent"] .startswith(f"00-{ctx.trace_id:032x}-{ctx.span_id:016x}-0")
    assert r.headers["x-trace-id"] == f"{ctx.trace_id:032x}"
    root = by_name["gateway.request"].attributes
    assert (root["gateway.mcp.server"], root["mcp.method.name"], root["gateway.outcome"]) == (
        "tools", "tools/call", "relayed")
    assert "secret" not in "".join(s.to_json() for s in by_name.values())


# ---------------------------------------------------------------- upstream failures

@pytest.mark.parametrize("server, status, code", [
    ("down", 502, "upstream_unavailable"), ("slow", 504, "upstream_timeout"), ("err500", 502, "upstream_error"),
    ("err401", 502, "upstream_error"), ("redirect", 502, "upstream_error"), ("html", 502, "upstream_error"),
    ("err429html", 502, "upstream_error")])
def test_upstream_failures(mcp, tmp_path, server, status, code):
    r = post(mcp, rpc(), server=server)
    assert r.status_code == status and "/srv" not in r.text
    assert r.json() == {"jsonrpc": "2.0", "id": 1, "error": {
        "code": -31000 - status, "message": r.json()["error"]["message"],
        "data": {"error": code, "request_id": r.headers["x-request-id"]}}}
    assert "x-ratelimit-limit-requests" in r.headers
    failed, completed = events(tmp_path)
    assert (failed["event"], failed["reason"], failed["server"]) == ("upstream.failed", code, server)
    assert (completed["decision"], completed["outcome"]) == ("error", "upstream_failed")


def test_upstream_json_rpc_error_passes(mcp):
    r = post(mcp, rpc(), server="err404")
    assert r.status_code == 404 and r.json()["error"]["code"] == -32601


# ---------------------------------------------------------------- Origin, HTTP method, key, limits, server

@pytest.mark.parametrize("origin", ["https://evil.example", "null", "", ORIGIN + "/", ORIGIN.upper(),
                                    ORIGIN + ".evil.example", "http://app.example.com"])
def test_other_origins_are_refused(mcp, upstream, tmp_path, origin):
    r = post(mcp, rpc(), hdrs(origin=origin))
    check_refused(r, upstream, tmp_path, 403, "origin")


def test_origin_sent_twice(mcp, upstream, tmp_path):
    r = post(mcp, rpc(), [*hdrs().items(), ("origin", ORIGIN), ("origin", ORIGIN)])
    check_refused(r, upstream, tmp_path, 403, "origin")


def test_allowed_origin(mcp):
    assert post(mcp, rpc(), hdrs(origin=ORIGIN)).status_code == 200


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE", "OPTIONS"])
def test_origin_comes_before_everything_else(mcp, upstream, tmp_path, method):
    """No key, no body, any HTTP method, an unknown server: still the Origin's 403."""
    r = mcp.request(method, "/mcp/nope", headers={"origin": "https://evil.example"})
    denied = check_refused(r, upstream, tmp_path, 403, "origin")
    assert "server" not in denied and "tenant" not in denied


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "PATCH", "OPTIONS", "HEAD"])
def test_only_post(mcp, upstream, tmp_path, method):
    r = mcp.request(method, "/mcp/tools", headers=hdrs())
    check_refused(r, upstream, tmp_path, 405, "bad_request")
    assert r.headers["allow"] == "POST"


@pytest.mark.parametrize("key", [None, "Bearer sk-gw-wrong"])
def test_bad_key(mcp, upstream, tmp_path, key):
    r = post(mcp, rpc(), hdrs(authorization=key))
    assert r.status_code == 401 and upstream.requests == []
    assert r.json()["id"] is None and r.json()["error"]["code"] == -31401  # refused before the body is read
    assert r.json()["error"]["data"] == {"error": "invalid_api_key" if key else "missing_api_key",
                                         "request_id": r.headers["x-request-id"]}
    assert [e["event"] for e in events(tmp_path)] == ["auth.denied", "request.completed"]
    assert events(tmp_path)[0]["server"] == "tools" and events(tmp_path)[1]["outcome"] == "refused"


def test_requests_per_minute_are_shared_with_chat(make_client, upstream, tmp_path):
    client = make_client(mcp_cfg(tmp_path, default_limits={"requests_per_minute": 2, "tokens_per_minute": 10_000}),
                         span_exporter=InMemorySpanExporter())
    assert post(client, rpc()).status_code == 200
    client.post("/v1/chat/completions", json={"model": "nope"}, headers={"authorization": f"Bearer {KEY_A}"})
    r = post(client, rpc())
    assert r.status_code == 429 and len(upstream.requests) == 1
    assert (r.json()["jsonrpc"], r.json()["id"], r.json()["error"]["code"]) == ("2.0", None, -31429)
    assert r.json()["error"]["data"]["error"] == "requests_rate_limit_exceeded"
    # Only the body differs from the chat API's 429.
    chat = client.post("/v1/chat/completions", json={"model": "nope"}, headers={"authorization": f"Bearer {KEY_A}"})
    assert chat.status_code == 429 and chat.json()["error"]["code"] == "requests_rate_limit_exceeded"
    assert set(r.headers) == set(chat.headers) >= {
        "retry-after", "retry-after-ms", "x-ratelimit-limit-requests", "x-ratelimit-remaining-requests",
        "x-ratelimit-reset-requests", "x-request-id", "x-trace-id"}
    assert [(e["event"], e.get("outcome")) for e in events(tmp_path) if e["request_id"] == r.headers["x-request-id"]] == [
        ("ratelimit.denied", None), ("request.completed", "refused")]


def test_unknown_and_forbidden_servers_look_the_same(mcp, upstream, tmp_path):
    answers = []
    for key, server, recorded in [(KEY_A, "nope-made-up", None), (KEY_A, "other", "other"), (KEY_B, "tools", "tools")]:
        r = post(mcp, rpc(), hdrs(key=key), server=server)
        denied = check_refused(r, upstream, tmp_path, 404, "unknown_server")
        assert denied.get("server") == recorded
        error = r.json()["error"]
        assert error["data"].pop("request_id") == r.headers["x-request-id"]
        answers.append(error)
    assert answers[0] == answers[1] == answers[2]
    assert "made-up" not in json.dumps(events(tmp_path))


# ---------------------------------------------------------------- the body

RAW = [(b"{", -32700, "not JSON"), (b"\xff{}", -32700, "not UTF-8"), (b"[" * 200_000, -32700, "nested"),
       (b'{"id": ' + b"1" * 5000 + b"}", -32700, "digits"),
       (json.dumps(rpc(params={"x": float("nan")})).encode(), -32700, "NaN"),
       (json.dumps(rpc(params={"x": 0})).replace('"x": 0', '"x": 1e999').encode(), -32700, "infinite")]


@pytest.mark.parametrize("content, rpc_code", [r[:2] for r in RAW], ids=[r[2] for r in RAW])
def test_not_json(make_client, upstream, tmp_path, content, rpc_code):
    client = make_client(mcp_cfg(tmp_path, max_body_bytes=1_000_000))
    check_refused(post(client, content, hdrs()), upstream, tmp_path, 400, "bad_request", rpc_code)


@pytest.mark.parametrize("body", [
    [rpc(), rpc(id=2)], [], "text", rpc(id=None), rpc(id=True), rpc(id=1.5), rpc(id="\ud800"),
    {k: v for k, v in rpc("notifications/cancelled").items() if k != "id"},
    {"jsonrpc": "2.0", "id": 1, "result": {}}, {**rpc(), "result": {}}, {**rpc(), "Method": "tools/call"},
    rpc(jsonrpc="1.0"), {**rpc(), "method": 5}, {**rpc(), "params": [1]}, {**rpc(), "params": None}],
    ids=lambda b: json.dumps(b)[:40])
def test_not_one_json_rpc_request(mcp, upstream, tmp_path, body):
    r = post(mcp, json.dumps(body), hdrs())
    check_refused(r, upstream, tmp_path, 400, "bad_request", -32600)
    assert "id" in r.json()  # null if there was no valid one: SDK clients need the field


@pytest.mark.parametrize("id", ["abc", 7, 0, ""])
def test_errors_carry_the_callers_id_once_it_is_known(make_client, upstream, tmp_path, monkeypatch, id):
    client = make_client(mcp_cfg(tmp_path))
    assert post(client, "{", hdrs()).json()["id"] is None
    assert post(client, rpc(id=id), hdrs(mcp_method="x")).json()["id"] == id
    assert post(client, rpc(id=id), server="down").json()["id"] == id

    async def broken(*args):
        raise RuntimeError("a bug")
    monkeypatch.setattr("gateway.mcp._send", broken)
    r = post(client, rpc(id=id))
    assert (r.status_code, r.json()["id"], r.json()["error"]["code"]) == (500, id, -31500)


def test_media_type_and_size(mcp, upstream, tmp_path):
    check_refused(post(mcp, rpc(), hdrs(content_type="text/plain")), upstream, tmp_path, 415, "bad_request")
    check_refused(post(mcp, call(x="a" * 5000)), upstream, tmp_path, 413, "bad_request")


@pytest.mark.parametrize("body", [
    rpc(version=None), rpc(version=5), rpc(version=""), {**rpc(), "params": {"_meta": [V]}},
    {k: v for k, v in rpc().items() if k != "params"}])
def test_body_without_a_version(mcp, upstream, tmp_path, body):
    check_refused(post(mcp, body, hdrs()), upstream, tmp_path, 400, "bad_request", -32602)


@pytest.mark.parametrize("name", [None, 5, "", ["echo"]])
def test_call_without_a_name(mcp, upstream, tmp_path, name):
    body = rpc("tools/call", {"name": name})
    check_refused(post(mcp, body, hdrs(body, name="echo")), upstream, tmp_path, 400, "bad_request", -32602)


# ---------------------------------------------------------------- the protocol version

def test_other_version(mcp, upstream, tmp_path):
    r = post(mcp, rpc(version="2025-11-25"), hdrs(mcp_protocol_version="2025-11-25"))
    check_refused(r, upstream, tmp_path, 400, "version", -32022)
    assert r.json()["error"]["data"] == {"supported": [V], "requested": "2025-11-25"} and r.json()["id"] == 1


def test_initialize_of_an_older_client(mcp, upstream, tmp_path):
    """It has no version header: a header mismatch by the spec, and the error says which version works."""
    body = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
    r = post(mcp, body, hdrs(mcp_protocol_version=None, mcp_method=None))
    denied = check_refused(r, upstream, tmp_path, 400, "header_mismatch", -32020)
    error = r.json()["error"]
    assert V in error["message"] and error["data"] == {"supported": [V]} and r.json()["id"] == 0
    assert "method" not in denied


# ---------------------------------------------------------------- headers against the body

HELLO, HELLO_B64 = "Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="                       # both from the
LITERAL, LITERAL_B64 = "=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="         # specification


@pytest.mark.parametrize("name, header", [
    ("echo", "echo"), (HELLO, HELLO_B64), (LITERAL, LITERAL_B64), ("two words", "two words"),
    (" padded ", "=?base64?IHBhZGRlZCA=?="), ("line\nbreak", "=?base64?bGluZQpicmVhaw==?="),
    ("=?BASE64?eA==?=", "=?BASE64?eA==?="),  # not the marker: it is case-sensitive
])
def test_matching_names(mcp, upstream, name, header):
    body = rpc("prompts/get", {"name": name})  # tool names have a narrower character set
    assert post(mcp, body, hdrs(body, name=header)).status_code == 200
    assert upstream.last.headers["mcp-name"] == header
    assert json.loads(upstream.last.content)["params"]["name"] == name


def test_unneeded_encoding_is_accepted_and_undone(mcp, upstream):
    assert post(mcp, call(), hdrs(call(), name="=?base64?ZWNobw==?=")).status_code == 200
    assert upstream.last.headers["mcp-name"] == "echo"


@pytest.mark.parametrize("method, field", [("tools/call", "name"), ("prompts/get", "name"), ("resources/read", "uri")])
def test_which_field_the_name_repeats(mcp, upstream, tmp_path, method, field):
    body = rpc(method, {"name": "decoy", "uri": "decoy", field: "echo"})
    assert post(mcp, body, hdrs(body, name="echo")).status_code == 200
    assert upstream.requests
    upstream.requests.clear()
    check_refused(post(mcp, body, hdrs(body, name="decoy")), upstream, tmp_path, 400, "header_mismatch", -32020)


EVIL = "delete_everything"
MISMATCHES = {
    "no method": (call(), {"mcp_method": None}),
    "other method": (call(), {"mcp_method": "tools/list"}),
    "method in another case": (call(), {"mcp_method": "Tools/Call"}),
    "method in base64": (call(), {"mcp_method": "=?base64?dG9vbHMvY2FsbA==?="}),
    "no name": (call(), {"mcp_name": None}),
    "allowed name, other body": (call(EVIL), {"mcp_name": "echo"}),
    "allowed name in base64, other body": (call(EVIL), {"mcp_name": "=?base64?ZWNobw==?="}),
    "name in another case": (call(), {"mcp_name": "Echo"}),
    "the body holds the encoded text": (call("=?base64?ZWNobw==?="), {"mcp_name": "=?base64?ZWNobw==?="}),
    "a literal marker sent plain": (call(LITERAL), {"mcp_name": LITERAL}),
    "marker in upper case": (call(), {"mcp_name": "=?BASE64?ZWNobw==?="}),
    "not base64": (call(), {"mcp_name": "=?base64?ZW!obw==?="}),
    "no padding": (call(), {"mcp_name": "=?base64?ZWNobw?="}),
    "too much padding": (call(), {"mcp_name": "=?base64?ZWNobw===?="}),
    "stray bits": (call(), {"mcp_name": "=?base64?ZWNobx==?="}),
    "space in base64": (call(), {"mcp_name": "=?base64?ZWNo bw==?="}),
    "URL-safe alphabet": (call("a?>"), {"mcp_name": "=?base64?YT8-?="}),
    "base64 of bad UTF-8": (call(), {"mcp_name": "=?base64?//4=?="}),
    "markers that overlap": (call(), {"mcp_name": "=?base64?="}),
    "spaces around": (call(" echo "), {"mcp_name": " echo "}),
    "lone surrogate": (call("\ud800"), {"mcp_name": "=?base64?7aCA?="}),
    "other version in the body": (rpc(version="2025-11-25"), {}),
}


@pytest.mark.parametrize("body, changes", MISMATCHES.values(), ids=MISMATCHES)
def test_mismatch(mcp, upstream, tmp_path, body, changes):
    r = post(mcp, body, hdrs(body, **{"name": "x" if body["method"] == "tools/call" else None, **changes}))
    check_refused(r, upstream, tmp_path, 400, "header_mismatch", -32020)
    assert r.json()["id"] == 1


@pytest.mark.parametrize("header", ["mcp-protocol-version", "mcp-method", "mcp-name"])
@pytest.mark.parametrize("second", ["same", "other"])
def test_header_sent_twice(mcp, upstream, tmp_path, header, second):
    h = hdrs(call())
    r = post(mcp, call(), [*h.items(), (header, h[header] if second == "same" else "tools/list")])
    check_refused(r, upstream, tmp_path, 400, "header_mismatch", -32020)


def test_duplicate_json_keys(mcp, upstream, tmp_path):
    """The gateway checks the last one and sends only that one."""
    raw = json.dumps(call()).replace('"name": "echo"', '"name": "%s", "name": "echo"' % EVIL)
    assert post(mcp, raw, hdrs(call())).status_code == 200
    assert EVIL not in upstream.last.content.decode()
    upstream.requests.clear()
    check_refused(post(mcp, raw, hdrs(call(), name=EVIL)), upstream, tmp_path, 400, "header_mismatch", -32020)


@pytest.mark.parametrize("extra", [{"Name": EVIL}, {"NAME": EVIL}, {"_META": {}}])
def test_second_spelling_of_a_checked_key(mcp, upstream, tmp_path, extra):
    body = call()
    body["params"].update(extra)
    check_refused(post(mcp, body, hdrs(body)), upstream, tmp_path, 400, "bad_request", -32602)


def test_header_encoding_round_trip():
    rnd = random.Random(7)
    alphabet = "aZ0 =?/\t\n\x7f\u00e9世😀-_"
    for _ in range(5000):
        text = "".join(rnd.choices(alphabet, k=rnd.randint(1, 12)))
        header = encode_header_value(text)
        assert header.isascii() and header.isprintable() and header == header.strip()
        assert decode_header_value(header) == text


@pytest.mark.parametrize("value", [
    "a" * 100_000, "a" + " " * 100_000 + "\t", " " * 100_000, "=?base64?" * 11_000 + "?=",
    "=?base64?" + "A" * 100_000 + "?=", "=?base64?" + "=" * 100_000 + "?=", "\xff" * 100_000])
def test_header_values_are_checked_in_time(value):
    t0 = time.perf_counter()
    decode_header_value(value)
    encode_header_value(value)
    assert time.perf_counter() - t0 < 0.1


# ---------------------------------------------------------------- which methods

def test_a_method_not_listed_is_denied(make_client, upstream, tmp_path):
    client = make_client(mcp_cfg(tmp_path, methods=["server/discover", "tools/list"]))
    for method in ("server/discover", "tools/list"):
        assert post(client, rpc(method)).status_code == 200
    upstream.requests.clear()
    r = post(client, call())
    denied = check_refused(r, upstream, tmp_path, 404, "method_denied", -32601)
    assert (denied["method"], denied["server"], denied["tenant"]) == ("tools/call", "tools", "team-a")
    assert "tool" not in denied


@pytest.mark.parametrize("method", ["ping", "initialize", "tasks/get", "made-up/method", *sorted(
    METHODS - {"server/discover", "tools/list", "tools/call", "resources/read", "prompts/get"})])
def test_other_methods_are_denied(mcp, upstream, tmp_path, method):
    r = post(mcp, rpc(method))
    denied = check_refused(r, upstream, tmp_path, 404, "method_denied", -32601)
    assert denied.get("method") == (method if method in METHODS else None)
    assert r.json()["error"]["message"] == "Method not found"


# ---------------------------------------------------------------- what is recorded

def test_no_content_anywhere(mcp, upstream, tmp_path, caplog):
    caplog.set_level(logging.INFO)
    upstream.sse = [b'data: {"result": "SENTINEL-result"}\n\n']
    assert post(mcp, call(text="SENTINEL-argument")).content == upstream.sse[0]
    post(mcp, call("SENTINEL-tool", text="SENTINEL-argument"))
    post(mcp, call("SENTINEL-tool"), hdrs(call(), name="SENTINEL-header"))
    post(mcp, rpc("SENTINEL-method"))
    post(mcp, rpc(), server="SENTINEL-server")
    post(mcp, rpc(), hdrs(origin="https://SENTINEL-origin"))
    post(mcp, rpc(), hdrs(mcp_protocol_version="SENTINEL-version"))
    recorded = json.dumps(events(tmp_path)) + "".join(r.getMessage() for r in caplog.records if r.name.startswith("gateway"))
    assert recorded.count("request.completed") == 7
    assert "SENTINEL" not in recorded and KEY_A not in recorded


def test_unwritable_audit_log_refuses(mcp, upstream, monkeypatch):
    from gateway import audit
    real = audit.os.write

    def full(fd, data):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(audit.os, "write", full)
    r = post(mcp, rpc(), hdrs(origin="https://evil.example"))
    assert r.status_code == 503 and r.json()["error"]["data"]["error"] == "audit_unavailable"
    assert post(mcp, rpc()).status_code == 503 and upstream.requests == []
    monkeypatch.setattr(audit.os, "write", real)
    assert post(mcp, rpc()).status_code == 200


# ---------------------------------------------------------------- SSE

@pytest.mark.parametrize("parts", [
    [b'data: {"a": 1}\n\n', b'data: {"b": 2}\n\n'],
    [b'event: message\r\ndata: {"a": 1}\r\n\r\n', b":\r\n\r\n", b"data: x\r\n\r\n"],
    [b"da", b'ta: {"a"', b": 1}\n", b"\nid: 7\nretry: 5\ndata: \xe4\xb8", b"\x96\n\n"],
    [b"data: no blank line at the end"], [b"data: " + b"x" * 200_000 + b"\n\n"]])
def test_sse_bytes_are_unchanged(mcp, upstream, tmp_path, parts):
    upstream.sse = parts
    r = post(mcp, call())
    assert r.content == b"".join(parts)
    assert r.headers["content-type"].startswith("text/event-stream") and r.headers["x-accel-buffering"] == "no"
    assert "mcp-session-id" not in r.headers
    e = events(tmp_path)[-1]
    assert e["stream"] is True and e["outcome"] == "relayed" and e["bytes_out"] == len(r.content)


class GatedBody(httpx.AsyncByteStream):
    """Sends one event, then waits for `gate`, then sends another (or fails)."""

    def __init__(self, fail=False):
        self.gate, self.fail, self.closed = asyncio.Event(), fail, False

    async def __aiter__(self):
        yield b"data: one\n\n"
        await self.gate.wait()
        if self.fail:
            raise httpx.ReadError("connection reset")
        yield b"data: two\n\n"

    async def aclose(self):
        self.closed = True


def drive(cfg, body, on_first=lambda body, gone: None, request=None, raw_headers=()):
    """One tools/call straight through ASGI. `on_first(body, gone)` runs when the client has the first event.
    `raw_headers` replace the correct ones, as bytes: TestClient re-encodes anything that isn't ASCII."""
    request = request or call()
    names = {k for k, _ in raw_headers}
    headers = [(k.encode(), v.encode()) for k, v in hdrs(call()).items() if k.encode() not in names]

    async def main():
        async def server(req):
            body.request = req
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=body)
        app = create_starlette_app(cfg, transport=httpx.MockTransport(server))
        incoming, gone, got = [json.dumps(request).encode()], asyncio.Event(), []

        async def receive():
            if incoming:
                return {"type": "http.request", "body": incoming.pop(), "more_body": False}
            await gone.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            if message.get("body"):
                got.append(message["body"])
                if len(got) == 1:
                    on_first(body, gone)

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                 "method": "POST", "path": "/mcp/tools", "raw_path": b"/mcp/tools", "query_string": b"",
                 "root_path": "", "scheme": "http", "client": ("test", 1), "server": ("test", 80),
                 "headers": [*headers, *raw_headers]}
        async with app.router.lifespan_context(app):
            await asyncio.wait_for(app(scope, receive, send), 5)
        return got
    return asyncio.run(main())


@pytest.mark.parametrize("name", [HELLO, HELLO.encode().decode("latin-1")], ids=["as UTF-8", "as latin-1"])
def test_raw_non_ascii_name_is_refused(tmp_path, name):
    """Header bytes have no agreed character set, so they never match, however the body reads them."""
    body = GatedBody()
    [answer] = drive(mcp_cfg(tmp_path), body, request=call(name), raw_headers=[(b"mcp-name", HELLO.encode())])
    assert json.loads(answer)["error"]["code"] == -32020 and not hasattr(body, "request")
    assert [e["reason"] for e in events(tmp_path)] == ["header_mismatch"] * 2


def test_raw_param_header_passes_byte_for_byte(tmp_path):
    body = GatedBody()
    drive(mcp_cfg(tmp_path), body, lambda b, gone: b.gate.set(), raw_headers=[(b"mcp-param-x", b"\xff\xfe")])
    assert (b"mcp-param-x", b"\xff\xfe") in body.request.headers.raw


def test_an_event_is_passed_on_before_the_next_exists(tmp_path):
    body = GatedBody()  # the second event is only released once the client has the first
    assert drive(mcp_cfg(tmp_path), body, lambda b, gone: b.gate.set()) == [b"data: one\n\n", b"data: two\n\n"]
    assert body.closed


def test_client_that_leaves_cancels_the_upstream(tmp_path):
    body = GatedBody()
    assert drive(mcp_cfg(tmp_path), body, lambda b, gone: gone.set()) == [b"data: one\n\n"]
    assert body.closed
    [allowed, e] = events(tmp_path)
    assert allowed["event"] == "mcp.tool.allowed"
    assert (e["outcome"], e["reason"], e["status"], e["bytes_out"]) == ("client_disconnected",) * 2 + (200, 11)


def test_upstream_that_breaks_mid_stream(tmp_path):
    body = GatedBody(fail=True)
    assert drive(mcp_cfg(tmp_path), body, lambda b, gone: b.gate.set()) == [b"data: one\n\n"]
    [allowed, e] = events(tmp_path)
    assert allowed["event"] == "mcp.tool.allowed"
    assert (e["outcome"], e["decision"], e["error"]) == ("upstream_failed", "error", "upstream_stream_ReadError")
    assert body.closed


def test_sse_over_real_connections(serve, tmp_path):
    """uvicorn, httpx and sockets on both sides: event by event, and leaving stops the server's stream."""
    gate, stopped = threading.Event(), threading.Event()

    async def endpoint(request):
        endless = (await request.json())["params"]["name"] == "endless"

        async def body():
            try:
                yield b"data: one\n\n"
                while not gate.is_set() or endless:
                    await asyncio.sleep(0.01)
                yield b"data: two\n\n"
            finally:
                stopped.set()
        return StreamingResponse(body(), media_type="text/event-stream")

    upstream_port = serve(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])]))
    cfg = mcp_cfg(tmp_path, servers={"tools": {"url": f"http://127.0.0.1:{upstream_port}/mcp"}})
    url = f"http://127.0.0.1:{serve(create_starlette_app(cfg))}/mcp/tools"

    with httpx.stream("POST", url, json=call(), headers=hdrs(call()), timeout=5) as r:
        chunks = r.iter_raw()
        assert next(chunks) == b"data: one\n\n" and not gate.is_set()
        gate.set()
        assert b"".join(chunks) == b"data: two\n\n"
    stopped.clear()
    with httpx.stream("POST", url, json=call("endless"), headers=hdrs(call("endless")), timeout=5) as r:
        assert next(r.iter_raw()) == b"data: one\n\n"
    assert stopped.wait(5)
    deadline = time.monotonic() + 5
    while len(events(tmp_path)) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert [e.get("outcome") for e in events(tmp_path)] == [None, "relayed", None, "client_disconnected"]


# ---------------------------------------------------------------- config

@pytest.mark.parametrize("change, message", [
    ({"tenant": {"nope": {}}}, "unknown MCP server"),
    ({"tenant": {"tools": {"methods": ["ping"]}}}, "methods"),
    ({"tenant": {"tools": {"methods": []}}}, "methods"),
    ({"tenant": {"tools": {"tools": {"allowed": ["*"]}}}}, "Extra inputs"),
    *(({"tenant": {"tools": {"tools": {kind: [rule]}}}}, "must be a tool name") for kind in ("allow", "deny")
      for rule in ("", "a*b", "*a", "**", "two words", "a/b", "caf\u00e9", "a\n", "x" * 129)),
    ({"mcp": {"servers": {"Bad/Name": {"url": "http://x/mcp"}}}}, "lowercase"),
    ({"mcp": {"servers": {"tools": {"url": "x/mcp"}}}}, "http://"),
    ({"mcp": {"allowed_origins": ["*"]}}, "not an origin"),
    ({"mcp": {"allowed_origins": ["null"]}}, "not an origin"),
    ({"mcp": {"allowed_origins": ["https://app.example.com/"]}}, "not an origin")])
def test_config_errors(change, message):
    base = make_cfg().model_dump()
    base["mcp"] = {"servers": {"tools": {"url": "http://x/mcp"}}, **change.get("mcp", {})}
    base["tenants"][0]["mcp"] = change.get("tenant", {})
    with pytest.raises(ValidationError, match=message):
        make_cfg(**base)


def test_no_mcp_section(client, upstream):
    assert post(client, rpc()).status_code == 404 and upstream.requests == []
