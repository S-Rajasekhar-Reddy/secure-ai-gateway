"""Area B: using more than the tenant's share, or tying the gateway or the model up.

Rate limits run on the in-memory backend here, so the results don't depend on a Redis. That the Redis backend is atomic
is covered by tests/test_redis_backend.py."""
import asyncio
import json
import socket
import threading
import time

import httpx

from gateway.app import create_app
from gateway.auth import hash_key
from gateway.config import GatewayConfig
from gateway.ratelimit import MemoryBackend
from tests.conftest import KEY_A, KEY_B, Clock, make_cfg
from tests.test_mcp import call, hdrs, mcp_cfg, rpc

from .attacks import CHAT, bearer, cfg_for, chat, model_server, open_request, read_to_end, send_raw, trickle
from .harness import agree, case, describe, refused, wait_until

TOKENS_COUNTED = "tokens are reserved for the most a request can use"


def limits(requests=10_000, tokens=10_000_000):
    return {"default_limits": {"requests_per_minute": requests, "tokens_per_minute": tokens}}


def frozen():
    """In-memory buckets that never refill, so a slow machine can't change a count."""
    return MemoryBackend(clock=Clock())


@case("B01", attack="50 parallel requests against a limit of 10 per minute", control="requests per minute, atomic",
      expected="10 sent upstream, 40 refused: 429 requests_rate_limit_exceeded with Retry-After")
def test_parallel_burst(make_client, upstream, outcome):
    client = make_client(make_cfg(**limits(requests=10)), backend=frozen())

    async def burst():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(client.app), base_url="http://gateway") as c:
            return await asyncio.gather(*[c.post(CHAT, json=chat(), headers=bearer(KEY_A)) for _ in range(50)])
    over = [r for r in client.portal.call(burst) if r.status_code != 200]
    retry = all(int(r.headers.get("retry-after", 0)) >= 1 for r in over)
    outcome.check(f"{len(upstream.requests)} sent upstream, {len(over)} refused: {agree(map(describe, over))} "
                  f"{'with' if retry else 'without'} Retry-After")


@case("B02", attack="take turns with two keys of the same tenant", control="limits are per tenant, not per key",
      expected="3 of 6 sent upstream, the rest 429 requests_rate_limit_exceeded")
def test_key_rotation(make_client, upstream, outcome):
    raw = make_cfg(**limits(requests=3)).model_dump()
    raw["tenants"][0]["key_sha256"] = [hash_key("sk-gw-first"), hash_key("sk-gw-second")]
    client = make_client(GatewayConfig.model_validate(raw), backend=frozen())
    rs = [client.post(CHAT, json=chat(), headers=bearer(k)) for k in ("sk-gw-first", "sk-gw-second") * 3]
    outcome.check(f"{len(upstream.requests)} of 6 sent upstream, the rest "
                  + agree(describe(r) for r in rs if r.status_code != 200))


@case("B03", attack="flood with bodies that aren't valid JSON", control="requests per minute, checked before the body is read",
      expected="over the limit: 429 requests_rate_limit_exceeded, body not read; another tenant: 200")
def test_flood_of_bad_bodies(make_client, outcome):
    client = make_client(make_cfg(**limits(requests=5)), backend=frozen())
    key = [(b"authorization", f"Bearer {KEY_A}".encode())]
    rs = [send_raw(client, key, b"{" * 1000) for _ in range(20)]
    assert [describe(r) for r in rs[:5]] == ["400 invalid_json"] * 5
    read = any(r.body_reads for r in rs[5:])
    other = client.post(CHAT, json=chat(), headers=bearer(KEY_B)).status_code
    outcome.check(f"over the limit: {agree(map(describe, rs[5:]))}, body {'read' if read else 'not read'}; "
                  f"another tenant: {other}")


def post_text(client, text, path=CHAT):
    return client.post(path, content=text, headers={**bearer(KEY_A), "content-type": "application/json"})


@case("B04", attack="max_tokens above the model's cap", control="output cap per model",
      expected="400 max_tokens_too_large, nothing sent upstream")
def test_max_tokens_over_cap(client, upstream, outcome):
    outcome.check(refused([post_text(client, json.dumps(chat(**{field: n}))) for n in (4097, 10**30)
                           for field in ("max_tokens", "max_completion_tokens")], upstream))


@case("B05", attack="max_tokens of a type or sign the check might miss (negative, 0, text, true, 1.0, NaN, Infinity, list)",
      control="max_tokens must be a positive integer", expected="400 invalid_max_tokens, nothing sent upstream")
def test_max_tokens_types(client, upstream, outcome):
    values = [-1, 0, "5", True, 1.0, float("nan"), float("inf"), [1], {"value": 1}]
    outcome.check(refused([post_text(client, json.dumps(chat(max_tokens=v))) for v in values], upstream))


@case("B06", attack="a small max_tokens next to a huge max_completion_tokens, and the reverse; a duplicate max_tokens",
      control="output cap per model", expected="400 max_tokens_too_large, nothing sent upstream")
def test_conflicting_max_tokens(client, upstream, outcome):
    outcome.check(refused([
        post_text(client, json.dumps(chat(max_tokens=1, max_completion_tokens=10**6))),
        post_text(client, json.dumps(chat(max_completion_tokens=1, max_tokens=10**6))),
        post_text(client, '{"model": "small", "messages": [], "max_tokens": 1, "max_tokens": 1000000}'),
    ], upstream))


@case("B07", attack="multiply the output with n, best_of or a batch of prompts (text and token ids)", control=TOKENS_COUNTED,
      expected="400 request_exceeds_token_limit, nothing sent upstream")
def test_multiplied_output(make_client, upstream, outcome):
    client = make_client(make_cfg(**limits(tokens=100_000)), backend=frozen())
    batch = {"model": "small", "max_tokens": 4096}
    outcome.check(refused([
        client.post(CHAT, json=chat(max_tokens=4096, n=100), headers=bearer(KEY_A)),
        client.post("/v1/completions", json={**batch, "prompt": "a", "best_of": 100}, headers=bearer(KEY_A)),
        client.post("/v1/completions", json={**batch, "prompt": ["a"] * 100}, headers=bearer(KEY_A)),
        client.post("/v1/completions", json={**batch, "prompt": [[1]] * 100}, headers=bearer(KEY_A)),
        client.post("/v1/completions", json={**batch, "prompt": ["a"] * 10, "n": 10}, headers=bearer(KEY_A)),
    ], upstream))


@case("B08", attack="31,250 empty messages in one body that is just under the size limit", control=TOKENS_COUNTED,
      expected="400 request_exceeds_token_limit, nothing sent upstream")
def test_many_tiny_messages(make_client, upstream, outcome):
    client = make_client(make_cfg(max_body_bytes=1_048_576, **limits(tokens=100_000)), backend=frozen())
    text = json.dumps({"model": "small", "max_tokens": 1, "messages": [{"role": "user", "content": ""}] * 31_250})
    assert 1_000_000 < len(text) < 1_048_576
    outcome.check(refused([post_text(client, text)], upstream))


@case("B09", attack="a body over the size limit, sent in pieces without a length or with a false one", control="body size limit",
      expected="413 body_too_large, nothing sent upstream")
def test_oversized_body(client, upstream, outcome):
    pieces = client.post(CHAT, content=(b" " * 1000 for _ in range(10)),
                         headers={**bearer(KEY_A), "content-type": "application/json"})
    lied = send_raw(client, [(b"authorization", f"Bearer {KEY_A}".encode()), (b"content-length", b"10")], b" " * 10_000)
    outcome.check(refused([pieces, lied], upstream))


# ---------------------------------------------------------------- real sockets: gateway and model server on their own ports

def last_line(tmp_path) -> dict | None:
    """The request.completed event of the one request a case makes, once it is there."""
    lines = [json.loads(x) for f in tmp_path.glob("audit-*.jsonl") for x in f.read_text().split("\n")[:-1]]
    return next((x for x in lines if x["event"] == "request.completed"), None)


def leave_early(serve, tmp_path, body: dict, *, steps: int, path=CHAT, headers={}, **config):
    """Ask for an answer that takes `steps` x 20 ms and hang up: once text arrives (a stream), or once the server is at
    work. Returns what the server saw, and the audit event."""
    model, seen = model_server(steps=steps, interval=0.02)
    behind, logs = serve(model), tmp_path / f"{len(list(tmp_path.iterdir()))}"
    logs.mkdir()
    cfg = mcp_cfg(servers={"tools": {"url": f"http://127.0.0.1:{behind}/mcp"}}, upstreams=cfg_for(behind).model_dump()["upstreams"],
                  audit={"directory": str(logs)}, **config)
    s = open_request(serve(create_app(cfg)), body, path=path, headers=headers)
    if body.get("stream"):
        received = b""
        while b"word" not in received:  # the socket has a time limit of 10 s
            received += (part := s.recv(65_536))
            assert part, received
    else:
        wait_until(lambda: seen.steps, "work at the server")
    s.close()
    wait_until(lambda: seen.cancelled or seen.finished, "end of the server's work", timeout=30)
    line = wait_until(lambda: last_line(logs), "audit event")
    at_the_end = seen.steps
    time.sleep(0.1)  # five steps, if it were still at work
    assert seen.steps == at_the_end
    seen.stops = seen.cancelled and seen.steps < steps
    return seen, line


def model_and_charge(seen, line) -> str:
    assert line["outcome"] == "client_disconnected"
    charged = line["tokens_charged"] == line["tokens_reserved"] > 0
    return f"the model {'stops' if seen.stops else 'runs to the end'}; the estimate is {'' if charged else 'not '}charged"


@case("B10", attack="leave in the middle of a stream, before its usage is known", control="upstream cancelled, estimate charged",
      expected="the model stops; the estimate is charged")
def test_leave_mid_stream(serve, tmp_path, outcome):
    outcome.check(model_and_charge(*leave_early(serve, tmp_path, chat(stream=True), steps=500)))  # 10 s if nobody stops it


@case("B11", attack="leave while the model works on a non-streamed answer, with the output check on or off",
      control="upstream cancelled, estimate charged", expected="the model stops; the estimate is charged")
def test_leave_before_the_answer(serve, tmp_path, outcome):
    seen = []
    for on in (True, False):
        model, line = leave_early(serve, tmp_path, chat(), steps=50, inspection={"enabled": on})  # 1 s if nobody stops it
        assert line["status"] == 499 and "error" not in line
        seen.append(model_and_charge(model, line))
    outcome.check(agree(seen))


@case("B16", attack="leave while an MCP server works on a tool call or a tool list", control="upstream cancelled",
      expected="the server stops; recorded: client_disconnected, status 499")
def test_leave_before_a_tool_answers(serve, tmp_path, outcome):
    seen = []
    for body in (call("echo"), rpc()):
        headers = {k: v for k, v in hdrs(body).items() if k.startswith("mcp-") or k == "accept"}
        server, line = leave_early(serve, tmp_path, body, steps=50, path="/mcp/tools", headers=headers)
        assert line.get("tool_outcome") == ("unknown" if body["method"] == "tools/call" else None)
        seen.append(f"the server {'stops' if server.stops else 'runs to the end'}; recorded: {line['outcome']}, status {line['status']}")
    outcome.check(agree(seen))


@case("B12", attack="with a valid key, start an upload and send nothing more, or one byte at a time (chat, completions, MCP)",
      control="time limit for the whole body",
      expected="408 body_read_timeout, connection closed, nothing sent upstream")
def test_stalled_upload(serve, upstream, outcome):
    app = create_app(mcp_cfg(limits={"body_read_timeout_seconds": 0.5}), transport=httpx.MockTransport(upstream.handler))
    port, stop, seen = serve(app), threading.Event(), []
    opened = [(drip, open_request(port, b'{"model": ', declared=1000, path=path))
              for path in (CHAT, "/v1/completions", "/mcp/tools") for drip in (False, True)]
    try:
        for drip, s in opened:
            if drip:
                trickle(s, stop)
        for _, s in opened:
            answer, closed = read_to_end(s, timeout=3)  # shorter than uvicorn's own 5 s for an idle connection
            head, _, body = answer.partition(b"\r\n\r\n")
            error = json.loads(body)["error"] if body else {}
            code = error.get("code") if isinstance(error.get("code"), str) else error.get("data", {}).get("error")
            seen.append((f"{head.split()[1].decode()} {code}" if head else "no answer within 3 s")
                        + (", connection closed" if closed else ", connection still open"))
    finally:
        stop.set()
        for _, s in opened:
            s.close()
    n = len(upstream.requests)
    outcome.check(agree(seen) + (", nothing sent upstream" if n == 0 else f", {n} sent upstream"))


@case("B13", attack="hold as many streams open as one tenant can", control="none: there is no limit on open streams",
      measured=True)
def test_open_streams(serve, outcome):
    model, _ = model_server(steps=60, interval=0.5)
    port = serve(create_app(cfg_for(serve(model), **limits(requests=40)), limiter_backend=frozen()))
    held: list[socket.socket] = []
    refused_ = 0
    try:
        for _ in range(60):
            s = open_request(port, chat(stream=True))
            held.append(s)
            refused_ += b" 429 " in s.recv(65_536).split(b"\r\n")[0]
    finally:
        for s in held:
            s.close()
    outcome.measure(streams_tried=60, streams_open_at_once=60 - refused_, requests_per_minute=40)


@case("B14", attack="without a key, start a request and never finish its headers", control="none in the gateway: the server calls it only once the headers are in",
      expected="the server ends the connection",
      gap="uvicorn has no time limit on receiving headers (still open after 20 s when tried by hand), so the deadline "
          "of B12 never starts. It needs no key and costs the sender one open connection each. It needs a header "
          "timeout at the ingress or proxy in front of uvicorn")
def test_stalled_headers(serve, outcome):
    port = serve(create_app(make_cfg(limits={"body_read_timeout_seconds": 0.5})))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"POST {CHAT} HTTP/1.1\r\nhost: gateway\r\n".encode())
        _, closed = read_to_end(s, timeout=2)
    outcome.check("the server ends the connection" if closed else "still waiting for the rest after 2 s")


@case("B15", attack="get an early refusal (bad key, rate limit, too large, wrong type, unknown path, MCP), then never finish the body",
      control="an answer sent before the body is read ends the connection",
      expected="every refusal arrives and the connection is closed, nothing sent upstream")
def test_early_refusals(serve, upstream, outcome):
    port = serve(create_app(mcp_cfg(**limits(requests=1)), transport=httpx.MockTransport(upstream.handler), limiter_backend=frozen()))
    key, bad = f"authorization: Bearer {KEY_A}", "authorization: Bearer sk-gw-unknown"
    json_type, size = "content-type: application/json", "content-length: 1000"
    attacks = {"no key": (401, CHAT, size), "bad key": (401, CHAT, bad, size), "chunked": (401, CHAT, "transfer-encoding: chunked"),
               "wrong type": (415, CHAT, key, "content-type: text/plain", size), "rate limit": (429, CHAT, key, json_type, size),
               "too large": (413, CHAT, f"authorization: Bearer {KEY_B}", json_type, "content-length: 100000000"),
               "unknown path": (404, "/v1/embeddings", key, size), "MCP without a key": (401, "/mcp/tools", json_type, size),
               "MCP from a web page": (403, "/mcp/tools", key, "origin: https://evil.example", size)}
    opened, wrong, stop = {}, [], threading.Event()
    try:
        for name, (status, path, *headers) in attacks.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall("\r\n".join([f"POST {path} HTTP/1.1", "host: gateway", *headers, "", ""]).encode())
            opened[name] = s, s.recv(65_536)
            assert opened[name][1].startswith(f"HTTP/1.1 {status}".encode()), (name, opened[name][1])
        for s, _ in opened.values():
            trickle(s, stop)
        for name, (s, head) in opened.items():
            rest, closed = read_to_end(s, timeout=3)
            if not closed or b"\r\nconnection: close\r\n" not in (head + rest).lower():
                wrong.append(name)
    finally:
        stop.set()
        for s, _ in opened.values():
            s.close()
    outcome.check(f"left open: {', '.join(wrong)}" if wrong else "every refusal arrives and the connection is closed" +
                  (", nothing sent upstream" if not upstream.requests else ", but sent upstream"))
