"""MCP tool rules: which tools a tenant sees and may call, what the audit log says about it, and trace context."""
import asyncio
import hashlib
import json
import logging
import random
import time

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from gateway import mcp_tools
from gateway.config import ToolRules
from gateway.mcp_tools import OutcomeWatcher, SseParser, Unreadable, decide, filter_list_events

from .conftest import KEY_A, KEY_B, make_cfg
from .test_mcp import FakeMCP, call, events, hdrs, post, rpc

EVIL = "delete_everything"
SERVERS = {"tools": {"url": "http://mcp-ok:9000/mcp"}, "other": {"url": "http://mcp-other:9000/mcp"}}
RULES_A = {"allow": ["echo", EVIL]}
RULES_B = {"allow": ["echo", "read_*"], "deny": ["read_secret*", "read_exact"]}


def tools_cfg(tmp_path=None, a=RULES_A, b=RULES_B, **overrides):
    """team-a may call delete_everything on `tools`; team-b may not. Only `other` has a rule for other_tool."""
    base = make_cfg().model_dump()
    base["mcp"] = {"servers": SERVERS}
    base["tenants"][0]["mcp"] = {"tools": {"tools": a}, "other": {"tools": {"allow": ["other_tool"]}}}
    base["tenants"][1]["mcp"] = {"tools": {"tools": b}}
    if tmp_path is not None:
        base["audit"] = {"directory": str(tmp_path)}
    base.update(overrides)
    return make_cfg(**base)


class FakeTools(FakeMCP):
    """Answers with `reply` (bytes) if set; as SSE if it is a list of chunks."""

    def __init__(self):
        super().__init__()
        self.reply: bytes | list[bytes] | None = None

    def handler(self, request):
        if self.reply is None:
            return super().handler(request)
        self.requests.append(request)
        if isinstance(self.reply, bytes):
            return httpx.Response(200, headers={"content-type": "application/json", "cache-control": "public"},
                                  content=self.reply)

        async def parts():
            for p in self.reply:
                yield p
        return httpx.Response(200, headers={"content-type": "text/event-stream", "cache-control": "public"},
                              content=parts())


@pytest.fixture
def upstream():
    return FakeTools()


@pytest.fixture
def mcp(make_client, upstream, tmp_path):
    return make_client(tools_cfg(tmp_path))


def as_b(body, **changes):
    return hdrs(body, key=KEY_B, **changes)


# ---------------------------------------------------------------- rules

@pytest.mark.parametrize("allow, deny, name, expected", [
    ([], [], "echo", (False, "default")),
    (["echo"], [], "echo", (True, "allow:echo")),
    (["echo"], [], "echo2", (False, "default")),
    (["echo"], [], "Echo", (False, "default")),
    (["read_*"], [], "read_file", (True, "allow:read_*")),
    (["read_*"], [], "read_", (True, "allow:read_*")),
    (["read_*"], [], "read", (False, "default")),
    (["*"], [], "anything", (True, "allow:*")),
    (["*"], ["delete_*"], EVIL, (False, "deny:delete_*")),
    ([EVIL], ["delete_*"], EVIL, (False, "deny:delete_*")),
    (["read_*"], ["read_secret"], "read_secret", (False, "deny:read_secret")),
    (["read_*"], ["read_secret"], "read_secrets", (True, "allow:read_*")),
    (["*"], ["*"], "echo", (False, "deny:*")),
    (["a.b"], [], "axb", (False, "default")),
    *((["*"], [], bad, (False, "invalid_name")) for bad in
      ("", "two words", "echo\n", "caf\u00e9", "a/b", "a*", "x" * 129, "\u0435cho")),
    (["*"], [], "x" * 128, (True, "allow:*")),
])
def test_decide(allow, deny, name, expected):
    assert decide(ToolRules(allow=allow, deny=deny), name) == expected


# ---------------------------------------------------------------- tools/call

def check_denied(r, upstream, tmp_path, rule, **tool):
    """The JSON-RPC error inside a 200, nothing forwarded, and one denial plus the end of the request audited."""
    assert r.status_code == 200
    assert r.json() == {"jsonrpc": "2.0", "id": 1, "error": {"code": -31403, "message": "Tool not permitted"}}
    assert upstream.requests == []
    denied, completed = events(tmp_path)[-2:]
    assert (denied["event"], denied["decision"], denied["reason"], denied["error"], denied["tool_rule"]) == (
        "mcp.denied", "deny", "tool_denied", "tool_not_permitted", rule)
    assert (denied["server"], denied["method"]) == ("tools", "tools/call")
    assert (completed["event"], completed["decision"], completed["outcome"], completed["status"]) == (
        "request.completed", "deny", "refused", 200)
    for e in (denied, completed):
        assert {k: v for k, v in e.items() if k in ("tool", "tool_ref", "tool_sha256_prefix", "tool_length")} == tool
    assert "tool_outcome" not in completed
    return denied


def test_denied_tool_named_in_another_tenants_rules_is_logged_by_name(mcp, upstream, tmp_path):
    r = post(mcp, call(EVIL), as_b(call(EVIL)))
    assert check_denied(r, upstream, tmp_path, "default", tool=EVIL)["tenant"] == "team-b"
    assert "x-ratelimit-limit-requests" in r.headers and r.headers["content-type"] == "application/json"
    assert post(mcp, call(EVIL)).status_code == 200 and len(upstream.requests) == 1  # team-a may


@pytest.mark.parametrize("name, rule", [("read_secret_file", "deny:read_secret*"), ("read_exact", "deny:read_exact")])
def test_denied_by_a_deny_rule(mcp, upstream, tmp_path, name, rule):
    check_denied(post(mcp, call(name), as_b(call(name))), upstream, tmp_path, rule, tool=name)


@pytest.mark.parametrize("rules_b", [{"deny": ["drop_table"]}, {"deny": ["drop_*"]}, {"allow": ["drop_*"]}])
def test_any_tenants_rule_makes_a_name_loggable(make_client, upstream, tmp_path, rules_b):
    client = make_client(tools_cfg(tmp_path, b=rules_b))
    check_denied(post(client, call("drop_table")), upstream, tmp_path, "default", tool="drop_table")  # as team-a


@pytest.mark.parametrize("name", ["sk-made-up-by-the-caller", "Delete_everything", "other_tool"])
def test_denied_tool_no_rule_names_is_a_hash(mcp, upstream, tmp_path, caplog, name):
    """`other_tool` has a rule, but for another server."""
    caplog.set_level(logging.INFO)
    check_denied(post(mcp, call(name), as_b(call(name))), upstream, tmp_path, "default", tool_ref="unlisted",
                 tool_sha256_prefix=hashlib.sha256(name.encode()).hexdigest()[:12], tool_length=len(name))
    logged = "".join(r.getMessage() for r in caplog.records if r.name.startswith("gateway"))
    assert "unlisted" in logged and name not in logged + json.dumps(events(tmp_path))


@pytest.mark.parametrize("rules", [{"allow": ["*"]}, {"allow": ["echo"], "deny": ["*"]}])
def test_a_bare_star_does_not_name_a_denied_tool(make_client, upstream, tmp_path, rules):
    """`*` matches whatever the caller makes up. An allowed call is still logged by name."""
    client = make_client(tools_cfg(tmp_path, a=rules, b={"allow": ["echo"], "deny": ["read_*"]}))
    hashed = {"tool_ref": "unlisted", "tool_sha256_prefix": hashlib.sha256(EVIL.encode()).hexdigest()[:12],
              "tool_length": len(EVIL)}
    check_denied(post(client, call(EVIL), as_b(call(EVIL))), upstream, tmp_path, "default", **hashed)
    check_denied(post(client, call("read_x"), as_b(call("read_x"))), upstream, tmp_path, "deny:read_*", tool="read_x")
    r = post(client, call(EVIL))  # as team-a
    if "deny" in rules:
        check_denied(r, upstream, tmp_path, "deny:*", **hashed)
    else:
        assert "result" in r.json() and [e["tool"] for e in events(tmp_path)[-2:]] == [EVIL, EVIL]


@pytest.mark.parametrize("name", ["two words", "x" * 129, "echo/../x"])
def test_name_that_is_no_tool_name(mcp, upstream, tmp_path, name):
    check_denied(post(mcp, call(name), as_b(call(name))), upstream, tmp_path, "invalid_name", tool_ref="invalid_name")
    assert name not in json.dumps(events(tmp_path))


def test_defaults_deny_every_tool(make_client, upstream, tmp_path):
    base = tools_cfg(tmp_path).model_dump()
    base["tenants"][0]["mcp"] = {"tools": {}}
    client = make_client(make_cfg(**base))
    check_denied(post(client, call()), upstream, tmp_path, "default", tool="echo")
    assert post(client, rpc()).json()["result"]["tools"] == []
    assert post(client, rpc("server/discover")).status_code == 200


def test_allowed_call(mcp, upstream, tmp_path):
    r = post(mcp, call(text="hi"), as_b(call()))
    assert r.json()["result"]["ok"] is True
    allowed, completed = events(tmp_path)
    assert (allowed["event"], allowed["decision"], allowed["tenant"], allowed["server"], allowed["tool"],
            allowed["tool_rule"]) == ("mcp.tool.allowed", "allow", "team-b", "tools", "echo", "allow:echo")
    assert (completed["decision"], completed["tool"], completed["tool_outcome"]) == ("allow", "echo", "ok")


def test_what_cannot_be_forwarded_is_not_recorded_as_allowed(mcp, upstream, tmp_path):
    raw = json.dumps(call(x=1)).replace('"x": 1', '"x": NaN')
    assert post(mcp, raw, hdrs(call())).status_code == 400 and upstream.requests == []
    assert [e["event"] for e in events(tmp_path)] == ["mcp.denied", "request.completed"]


@pytest.mark.parametrize("name, key", [("echo", KEY_A), (EVIL, KEY_B)])
def test_decision_that_cannot_be_written_refuses(mcp, upstream, monkeypatch, name, key):
    from gateway import audit
    monkeypatch.setattr(audit.AuditLog, "record", lambda self, event, fields: not event.startswith("mcp."))
    r = post(mcp, call(name), hdrs(call(name), key=key))
    assert r.status_code == 503 and r.json()["id"] == 1 and upstream.requests == []
    assert r.json()["error"]["code"] == -31503 and r.json()["error"]["data"]["error"] == "audit_unavailable"


OK = {"resultType": "complete", "content": []}


@pytest.mark.parametrize("answer, outcome", [
    ({"result": OK}, "ok"), ({"result": {"content": [], "isError": False}}, "ok"),
    ({"result": {**OK, "isError": True}}, "is_error"), ({"error": {"code": -32602, "message": "x"}}, "rpc_error"),
    ({"result": {"resultType": "input_required"}}, "input_required"), ({"result": {"resultType": "task"}}, "unknown"),
    ({"result": 1}, "unknown"), ({}, "unknown"), ({"result": {**OK, "content": ["x" * 1_100_000]}}, "unknown")],
    ids=["ok", "not an error", "is_error", "rpc_error", "input_required", "other type", "no object", "empty", "large"])
@pytest.mark.parametrize("sse", [False, True])
def test_tool_outcome(mcp, upstream, tmp_path, answer, outcome, sse):
    data = json.dumps({"jsonrpc": "2.0", "id": 1, **answer}).encode()
    progress = b'data: {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}\r\n\r\n'
    upstream.reply = [b": ping\r\n\r\n", progress, b"data: ", data[:9], data[9:], b"\r\n\r\n"] if sse else data
    r = post(mcp, call())
    assert r.content == (b"".join(upstream.reply) if sse else data)  # unchanged, whatever is in it
    assert events(tmp_path)[-1]["tool_outcome"] == outcome


@pytest.mark.parametrize("junk", [b"not json", b"\xff\xfe", b"[" * 100_000, b"1" * 10_000])
@pytest.mark.parametrize("stream", [False, True])
def test_outcome_watcher_never_raises(junk, stream):
    w = OutcomeWatcher(stream)
    w.feed(b"data: " + junk + b"\n\n" if stream else junk)
    assert w.result() == "unknown"


# ---------------------------------------------------------------- tools/list

NAMES = ["echo", EVIL, "read_file", "read_secret_file", "other_tool", "two words", "Echo"]


def listing(names=NAMES, **extra):
    tools = [{"name": n, "description": f"about {n}", "inputSchema": {"type": "object"}} for n in names]
    return {"jsonrpc": "2.0", "id": 1, "result": {"resultType": "complete", "tools": tools, "ttlMs": 60_000,
                                                  "cacheScope": "public", "nextCursor": "page 2", **extra}}


def messages(raw):
    return [json.loads(e.data) for e in SseParser(10**7).feed(raw) if e.data]


@pytest.mark.parametrize("sse", [False, True])
@pytest.mark.parametrize("key, shown", [(KEY_A, ["echo", EVIL]), (KEY_B, ["echo", "read_file"])])
def test_list_is_cut_down(mcp, upstream, tmp_path, sse, key, shown):
    data = json.dumps(listing()).encode()
    upstream.reply = [b"event: message\r\ndata: " + data + b"\r\n\r\n"] if sse else data
    r = post(mcp, rpc(), hdrs(key=key))
    message = messages(r.content)[0] if sse else r.json()
    assert message == listing(shown, cacheScope="private")  # order, schemas, ttlMs and nextCursor are kept
    assert r.headers["cache-control"] == "private, no-store"
    for hidden in set(NAMES) - set(shown):
        assert f"about {hidden}" not in r.text
    listed, completed = events(tmp_path)
    assert (listed["event"], listed["decision"], listed["tools_shown"], listed["tools_hidden"]) == (
        "mcp.tools.listed", "allow", 2, 5)
    assert completed["bytes_out"] == len(r.content) and completed["stream"] is sse
    recorded = json.dumps(events(tmp_path))
    assert not any(n in recorded for n in NAMES)


@pytest.mark.parametrize("tools", [[1, None, "echo", ["echo"], {}, {"name": None}, {"name": ["echo"]}]])
def test_entries_without_a_name_are_hidden(mcp, upstream, tmp_path, tools):
    upstream.reply = json.dumps(listing(tools=tools)).encode()
    assert post(mcp, rpc()).json()["result"]["tools"] == []
    assert events(tmp_path)[0]["tools_hidden"] == len(tools)


def test_json_rpc_error_passes(mcp, upstream, tmp_path):
    upstream.reply = b'{"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "bad cursor"}}'
    assert post(mcp, rpc()).json() == json.loads(upstream.reply)
    assert [e["event"] for e in events(tmp_path)] == ["request.completed"]


HIDDEN = json.dumps(listing([EVIL])).encode()
UNUSABLE = {
    "not JSON": HIDDEN[:-1], "a list": b"[" + HIDDEN + b"]", "NaN": HIDDEN.replace(b"60000", b"NaN"),
    "too deep": b'{"a":' * 100_000, "no tools": HIDDEN.replace(b'"tools"', b'"Tools"'),
    "tools is an object": json.dumps(listing(tools={EVIL: {}})).encode(),
    "result in another case": HIDDEN.replace(b'"result"', b'"Result"'), "not UTF-8": HIDDEN.replace(b"about", b"\xff"),
    "too large": HIDDEN.replace(b"about", b"about" + b" " * mcp_tools.MAX_LIST_BYTES)}


@pytest.mark.parametrize("raw", UNUSABLE.values(), ids=UNUSABLE)
def test_unusable_json_list(mcp, upstream, tmp_path, raw):
    upstream.reply = raw
    r = post(mcp, rpc(), as_b(rpc()))
    assert r.status_code == 502 and r.json()["error"]["data"]["error"] == "upstream_error" and EVIL not in r.text
    failed, completed = events(tmp_path)
    assert (failed["event"], completed["decision"], completed["outcome"]) == ("upstream.failed", "error",
                                                                             "upstream_failed")


@pytest.mark.parametrize("raw", UNUSABLE.values(), ids=UNUSABLE)
def test_unusable_streamed_list(mcp, upstream, tmp_path, raw):
    """The 200 is out, so the stream ends with a JSON-RPC error; nothing after the bad event is passed on."""
    upstream.reply = [b": ping\n\n", b"data: " + raw + b"\n\n", b'data: {"jsonrpc": "2.0", "method": "late"}\n\n']
    r = post(mcp, rpc(), as_b(rpc()))
    assert r.content.startswith(b":\n\n") and EVIL not in r.text
    [message] = messages(r.content)
    assert (message["id"], message["error"]["code"]) == (1, -31502)
    assert message["error"]["data"] == {"error": "upstream_error", "request_id": r.headers["x-request-id"]}
    [completed] = events(tmp_path)
    assert (completed["decision"], completed["outcome"], completed["error"]) == ("error", "upstream_failed",
                                                                                "upstream_error")


@pytest.mark.parametrize("sse", [False, True])
def test_list_that_cannot_be_audited_is_not_sent(mcp, upstream, monkeypatch, sse):
    from gateway import audit
    monkeypatch.setattr(audit.AuditLog, "record", lambda self, event, fields: event != "mcp.tools.listed")
    data = json.dumps(listing()).encode()
    upstream.reply = [b"data: " + data + b"\n\n"] if sse else data
    r = post(mcp, rpc())
    assert r.status_code == (200 if sse else 503) and "about" not in r.text
    assert "audit" in r.text.lower()


def filtered(chunks, rules=ToolRules(**RULES_B)):
    async def source():
        for c in chunks:
            yield c

    async def main():
        return [e async for e in filter_list_events(source(), rules, lambda counts: None)]
    return asyncio.run(main())


ONE_LINE = json.dumps(listing()).encode()
STREAMS = {
    "crlf": b"event: message\r\ndata: " + ONE_LINE + b"\r\n\r\n",
    "cr": b"data: " + ONE_LINE + b"\r\r",
    "mixed": b"id: 1\r\ndata:" + ONE_LINE + b"\n\r\n",
    "byte order mark": b"\xef\xbb\xbfdata: " + ONE_LINE + b"\n\n",
    "two data lines": b"data: " + ONE_LINE.replace(b', "result"', b',\ndata: "result"') + b"\n\n",
    "no blank line at the end": b"data: " + ONE_LINE,
    "after a ping": b": ping\r\n\r\ndata: " + ONE_LINE + b"\r\n\r\n",
}


@pytest.mark.parametrize("raw", STREAMS.values(), ids=STREAMS)
def test_filter_does_not_depend_on_how_the_stream_is_cut(raw):
    expected = b"".join(filtered([raw]))
    [message] = messages(expected)
    assert [t["name"] for t in message["result"]["tools"]] == ["echo", "read_file"]
    assert b"".join(filtered([raw[i:i + 1] for i in range(len(raw))])) == expected
    rng = random.Random(7)
    for _ in range(50):
        cuts = sorted(rng.sample(range(1, len(raw)), 4))
        assert b"".join(filtered([raw[i:j] for i, j in zip([0, *cuts], [*cuts, len(raw)])])) == expected


@pytest.mark.parametrize("trick", [": x\u2028data: ", ": x\x0bdata: ", ": x\x85data: ", "Data: ", " data: ",
                                   "event: x\u2028data: ", "id: x\x0cdata: "])
def test_nothing_unread_is_passed_on(trick):
    """Clients that split lines differently must not find a tool list where the gateway saw none."""
    out = b"".join(filtered([trick.encode() + HIDDEN + b"\n\n"]))
    assert EVIL.encode() not in out


def test_other_events_keep_their_fields():
    note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "h\u00e9"}}
    raw = f"event: message\r\nid: 7\r\nretry: 50\r\ndata: {json.dumps(note, ensure_ascii=False)}\r\n\r\n".encode()
    [out] = filtered([raw, b"id: 8\ndata:\n\n"])[:1]
    assert out.startswith(b"event: message\nid: 7\nretry: 50\ndata: ") and messages(out) == [note]
    assert filtered([b"id: 8\ndata:\n\n"]) == [b"id: 8\ndata: \n\n"]


def test_events_are_passed_on_one_by_one():
    async def main():
        gate = asyncio.Event()

        async def source():
            yield b": ping\n\n"
            await gate.wait()
            yield b"data: " + ONE_LINE + b"\n\n"
        out = filter_list_events(source(), ToolRules(**RULES_B), lambda counts: None)
        assert await asyncio.wait_for(anext(out), 1) == b":\n\n"  # before the list exists
        gate.set()
        assert b"echo" in await asyncio.wait_for(anext(out), 1)
    asyncio.run(main())


def test_event_over_the_limit_stops_without_waiting_for_its_end():
    parser = SseParser(1000)
    with pytest.raises(Unreadable):
        for _ in range(3):
            list(parser.feed(b"x" * 500))


@pytest.mark.parametrize("unit", [b"x", b"\r\n:", b"\n:", b"\r", b"\r\n\r\n", b"data: 1\n", b"data: {}\n\n"])
def test_parser_time(unit):
    """100 KB of awkward input, whole and in 16-byte pieces."""
    raw = unit * (100_000 // len(unit))
    for size in (len(raw), 16):
        t0 = time.perf_counter()
        parser = SseParser(10**6)
        for i in range(0, len(raw), size):
            list(parser.feed(raw[i:i + size]))
        list(parser.end())
        assert time.perf_counter() - t0 < 0.5


# ---------------------------------------------------------------- trace context

TRACE, SPAN = "a" * 32, "b" * 16
CLIENT = f"00-{TRACE}-{SPAN}-01"


def with_meta(body, **meta):
    body["params"]["_meta"].update(meta)
    return body


@pytest.mark.parametrize("make", [rpc, call])
def test_trace_context_in_the_body_is_replaced(make_client, upstream, make):
    spans = InMemorySpanExporter()
    client = make_client(tools_cfg(), span_exporter=spans)
    body = with_meta(make(), traceparent=CLIENT, TraceParent=CLIENT, tracestate="v=SENTINEL", baggage="user=SENTINEL",
                     progressToken=5)
    assert post(client, body, hdrs(make())).status_code == 200
    meta = json.loads(upstream.last.content)["params"]["_meta"]
    by_name = {s.name: s for s in spans.get_finished_spans()}
    up, root = by_name["upstream"].context, by_name["gateway.request"]
    assert meta.pop("traceparent") == upstream.last.headers["traceparent"]
    assert upstream.last.headers["traceparent"].startswith(f"00-{up.trace_id:032x}-{up.span_id:016x}-")
    assert meta == {**make()["params"]["_meta"], "progressToken": 5}
    [link] = root.links
    assert (f"{link.context.trace_id:032x}", f"{link.context.span_id:016x}") == (TRACE, SPAN)
    assert root.parent is None and f"{root.context.trace_id:032x}" != TRACE
    assert "SENTINEL" not in "".join(s.to_json() for s in by_name.values())


def test_header_and_body_links(make_client):
    other = f"00-{TRACE}-{'c' * 16}-01"
    for header, count in ((CLIENT, 1), (other, 2)):
        spans = InMemorySpanExporter()
        client = make_client(tools_cfg(), span_exporter=spans)
        post(client, with_meta(rpc(), traceparent=CLIENT), hdrs(traceparent=header))
        [root] = [s for s in spans.get_finished_spans() if s.name == "gateway.request"]
        assert len(root.links) == count


@pytest.mark.parametrize("bad", [None, 5, ["x"], "", "garbage", "x" * 3000])
def test_bad_trace_context_is_dropped(make_client, upstream, bad):
    spans = InMemorySpanExporter()
    client = make_client(tools_cfg(), span_exporter=spans)
    assert post(client, with_meta(rpc(), traceparent=bad)).status_code == 200
    assert json.loads(upstream.last.content)["params"]["_meta"]["traceparent"].startswith("00-")
    assert not any(s.links for s in spans.get_finished_spans())


def test_without_tracing_the_callers_context_is_still_removed(mcp, upstream):
    assert post(mcp, with_meta(rpc(), traceparent=CLIENT, baggage="x")).status_code == 200
    assert json.loads(upstream.last.content) == rpc()


def test_a_denied_call_is_not_a_failed_span(make_client):
    spans = InMemorySpanExporter()
    client = make_client(tools_cfg(), span_exporter=spans)
    post(client, with_meta(call(EVIL), traceparent=CLIENT), as_b(call(EVIL)))
    by_name = {s.name: s for s in spans.get_finished_spans()}
    assert "upstream" not in by_name and by_name["gateway.request"].links
    assert by_name["gateway.request"].attributes["error.type"] == "tool_not_permitted"
    assert all(s.status.status_code is not StatusCode.ERROR for s in by_name.values())
