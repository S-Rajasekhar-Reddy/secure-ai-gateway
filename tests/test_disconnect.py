"""A client that leaves early. However the response ends, a completion request is settled once, its
upstream response is closed, and it leaves one access-log line and one finished trace.

The app is driven as an ASGI server would, because TestClient can't disconnect. Servers report a lost
client in two ways: `receive()` returns http.disconnect (ASGI spec below 2.4, what uvicorn declares), or
`send()` raises OSError (2.4 and later), and then Starlette skips the response's background task."""
import asyncio
import json
import logging

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.background import BackgroundTask
from starlette.requests import ClientDisconnect

from gateway.asgi import create_starlette_app

from gateway.handlers import unless_client_leaves

from .conftest import KEY_A, make_cfg

CHAT = "/v1/chat/completions"
MODEL = "Qwen/Qwen3-8B-FP8"
USAGE_EVENT = b'data: {"choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}}\n\n'
OFF = {"enabled": False}
OUTCOME = "client_disconnected"


class UpstreamBody(httpx.AsyncByteStream):
    """Sends `parts`, then hangs unless `ends`. Records whether the gateway closed it."""

    def __init__(self, *parts: bytes, ends: bool = True):
        self.parts, self.ends, self.closed = parts, ends, False
        self.on_end = lambda: None

    async def __aiter__(self):
        for p in self.parts:
            yield p
            await asyncio.sleep(0)
        self.on_end()
        if not self.ends:
            await asyncio.sleep(3600)

    async def aclose(self):
        self.closed = True


class Result:
    def __init__(self, lines, spans, body, sent, settled):
        self.lines, self.body, self.sent, self.settled = lines, body, sent, settled
        self.spans = {s.name: s for s in spans.get_finished_spans()}
        self.roots = [s for s in spans.get_finished_spans() if s.name == "gateway.request"]


@pytest.fixture
def drive(caplog):
    """drive(...) -> Result: one request through the app, whose client leaves at a chosen moment."""
    caplog.set_level(logging.INFO, logger="gateway.access")

    def run(body: UpstreamBody, *, status=200, spec="2.3", leaves="before_first_byte", inspection=OFF,
            stream=True, ctype="text/event-stream"):
        spans, sent = InMemorySpanExporter(), []
        payload = json.dumps({"model": MODEL, "stream": stream,
                              "messages": [{"role": "user", "content": "hi"}]}).encode()

        async def upstream(request):
            return httpx.Response(status, headers={"content-type": ctype}, stream=body)

        async def main():
            app = create_starlette_app(make_cfg(inspection=inspection), span_exporter=spans,
                                       transport=httpx.MockTransport(upstream))
            incoming, gone = [payload], asyncio.Event()
            if leaves == "before_first_byte":
                gone.set()
            if leaves == "as_the_answer_ends":  # no step in between in which the gateway could stop reading
                body.on_end = gone.set

            async def receive():
                if leaves == "mid_upload":
                    if incoming:
                        return {"type": "http.request", "body": incoming.pop()[:10], "more_body": True}
                    return {"type": "http.disconnect"}
                if incoming:
                    return {"type": "http.request", "body": incoming.pop(), "more_body": False}
                await gone.wait()
                return {"type": "http.disconnect"}

            async def send(message):
                if spec == "2.4" and gone.is_set():
                    raise OSError("client is gone")
                # Give way like a server whose write buffer is full: the disconnect is seen while the
                # response headers are still waiting to be sent, before the relay has started.
                await asyncio.sleep(0.01)
                sent.append(message)
                if leaves == "after_first_chunk" and message.get("body"):
                    gone.set()
                    await asyncio.sleep(0.01)

            scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": spec}, "http_version": "1.1",
                     "method": "POST", "path": CHAT, "raw_path": CHAT.encode(), "query_string": b"",
                     "root_path": "", "scheme": "http", "client": ("test", 1), "server": ("test", 80),
                     "headers": [(b"content-type", b"application/json"),
                                 (b"authorization", f"Bearer {KEY_A}".encode())]}
            async with app.router.lifespan_context(app):
                settled = []
                limiter = app.state.gw.limiter
                original = limiter.settle

                async def settle(tenant, reserved, actual):
                    settled.append((reserved, actual))
                    await original(tenant, reserved, actual)
                limiter.settle = settle
                await asyncio.wait_for(app(scope, receive, send), 5)
                await asyncio.sleep(0.02)  # a generator closed late must not finish the request twice
                return settled

        settled = asyncio.run(main())
        lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "gateway.access"]
        return Result(lines, spans, body, sent, settled)
    return run


def check_finished_once(r: Result, *, charged):
    """One line, one trace, one settlement, upstream closed, all saying the client left."""
    assert len(r.lines) == 1 and len(r.roots) == 1
    line, root = r.lines[0], r.roots[0].attributes
    assert line["outcome"] == root["gateway.outcome"] == OUTCOME
    expected = line["tokens_reserved"] if charged == "estimate" else charged
    assert line["tokens_charged"] == root["gateway.tokens.charged"] == expected
    assert r.settled == [(line["tokens_reserved"], expected)]
    assert {"upstream", "settle"} <= set(r.spans)
    assert r.body.closed


def check_no_response_logged(r: Result, *, upstream_status):
    """499 says no response was sent; the upstream's own answer is still on record."""
    line = r.lines[0]
    assert line["status"] == r.roots[0].attributes["http.response.status_code"] == 499
    assert line["upstream_status"] == upstream_status and line.get("bytes_out", 0) == 0


@pytest.fixture
def background_runs(monkeypatch):
    """Counts the background tasks that ran to the end."""
    runs, original = [], BackgroundTask.__call__

    async def call(self):
        await original(self)
        runs.append(self)
    monkeypatch.setattr(BackgroundTask, "__call__", call)
    return runs


def test_disconnect_before_the_first_byte(drive, background_runs):
    r = drive(UpstreamBody(USAGE_EVENT, ends=False))
    assert r.sent == []                       # nothing reached the client, so the relay never started
    assert len(background_runs) == 1          # and the background task is what finished the request
    check_finished_once(r, charged="estimate")  # no usage seen: the estimate stands
    check_no_response_logged(r, upstream_status=200)


def test_send_error_before_the_first_byte(drive, background_runs):
    r = drive(UpstreamBody(USAGE_EVENT, ends=False), spec="2.4")
    assert r.sent == [] and background_runs == []  # Starlette skips it on this path
    check_finished_once(r, charged="estimate")
    check_no_response_logged(r, upstream_status=200)


@pytest.mark.parametrize("spec", ["2.3", "2.4"])
def test_upstream_4xx_is_refunded_even_if_the_client_left(drive, spec):
    r = drive(UpstreamBody(b'{"error": "bad temperature"}'), status=400, spec=spec, ctype="application/json")
    check_finished_once(r, charged=0)
    check_no_response_logged(r, upstream_status=400)


@pytest.mark.parametrize("spec", ["2.3", "2.4"])
@pytest.mark.parametrize("inspection", [OFF, {"enabled": True}])
def test_disconnect_mid_stream(drive, spec, inspection):
    text = "word " * 200  # longer than the inspection holdback, so a first chunk goes out
    event = b'data: {"choices": [{"delta": {"content": "%s"}}]}\n\n' % text.encode()
    # Two chunks: a 2.4 server only reports the lost client when the second one is sent.
    r = drive(UpstreamBody(event, event, ends=False), spec=spec,
              leaves="after_first_chunk", inspection=inspection)
    check_finished_once(r, charged="estimate")
    assert r.lines[0]["bytes_out"] > 0
    assert r.lines[0]["status"] == 200 and "upstream_status" not in r.lines[0]  # the 200 had been sent


def test_usage_seen_before_the_client_left_is_charged(drive):
    # Usage arrives in the first chunk, then the client leaves: real usage, not the estimate.
    r = drive(UpstreamBody(USAGE_EVENT + b'data: {"choices": [{"delta": {"content": "Hel"}}]}\n\n', ends=False),
              leaves="after_first_chunk")
    check_finished_once(r, charged=7)


ANSWER = json.dumps({"choices": [{"message": {"role": "assistant", "content": "Hello"}}], "usage": {"total_tokens": 7}}).encode()


def test_client_leaves_while_an_inspected_answer_arrives(drive):
    r = drive(UpstreamBody(ANSWER[:20], ends=False), stream=False, inspection={"enabled": True}, ctype="application/json")
    check_finished_once(r, charged="estimate")  # closed before the usage was there
    check_no_response_logged(r, upstream_status=200)
    assert "error" not in r.lines[0]


def test_client_leaves_as_an_inspected_answer_ends(drive):
    r = drive(UpstreamBody(ANSWER), stream=False, inspection={"enabled": True}, ctype="application/json", leaves="as_the_answer_ends")
    check_finished_once(r, charged=7)
    check_no_response_logged(r, upstream_status=200)


def test_client_leaves_as_an_uninspectable_answer_ends(drive):
    r = drive(UpstreamBody(b"not json"), stream=False, inspection={"enabled": True}, ctype="application/json",
              leaves="as_the_answer_ends")
    check_finished_once(r, charged="estimate")
    check_no_response_logged(r, upstream_status=200)
    assert r.lines[0]["error"] == "output_uninspectable"


def test_client_leaves_while_uploading(drive):
    r = drive(UpstreamBody(), leaves="mid_upload")
    assert len(r.lines) == 1 and len(r.roots) == 1
    line = r.lines[0]
    assert line["outcome"] == r.roots[0].attributes["gateway.outcome"] == OUTCOME
    assert line["status"] == r.roots[0].attributes["http.response.status_code"] == 499  # no response was sent
    assert "error" not in line and "upstream_status" not in line  # not our error, and nothing was forwarded
    assert "tokens_reserved" not in line and r.settled == []


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("inspection", [OFF, {"enabled": True}])
def test_a_finished_response_has_no_outcome(drive, stream, inspection):
    # http.disconnect also arrives after a normal response; that is not a client leaving early.
    answer = {"choices": [{"message": {"role": "assistant", "content": "Hello"}}], "usage": {"total_tokens": 7}}
    body = USAGE_EVENT if stream else json.dumps(answer).encode()
    r = drive(UpstreamBody(body), stream=stream, inspection=inspection, leaves="never",
              ctype="text/event-stream" if stream else "application/json")
    assert len(r.lines) == 1 and "outcome" not in r.lines[0]
    assert "gateway.outcome" not in r.roots[0].attributes
    assert r.lines[0]["tokens_charged"] == 7 and r.body.closed


@pytest.mark.parametrize("upstream_delay,status", [(0, 200), (0.2, 499)])
def test_real_uvicorn_client_leaves_before_the_first_byte(caplog, upstream_delay, status):
    """Real sockets: the client closes the connection before any body arrives. With no delay the response
    headers (200) are already out; with one, the client leaves before the upstream has even answered, and the request to it
    is cancelled."""
    uvicorn = pytest.importorskip("uvicorn")
    caplog.set_level(logging.INFO, logger="gateway.access")
    body = UpstreamBody(ends=False)

    async def main():
        reached = asyncio.Event()

        async def upstream(request):
            reached.set()
            try:
                await asyncio.sleep(upstream_delay)
            except asyncio.CancelledError:
                body.closed = True
                raise
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=body)

        app = create_starlette_app(make_cfg(inspection=OFF), transport=httpx.MockTransport(upstream))
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_config=None, access_log=False))
        serving = asyncio.create_task(server.serve())
        while not server.started:
            await asyncio.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        payload = json.dumps({"model": MODEL, "stream": True, "messages": []}).encode()
        _, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"POST {CHAT} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n"
                f"authorization: Bearer {KEY_A}\r\ncontent-length: {len(payload)}\r\n\r\n".encode() + payload)
        await asyncio.wait_for(reached.wait(), 5)
        await asyncio.sleep(0.05)
        w.close()
        for _ in range(200):
            if caplog.records and body.closed:
                break
            await asyncio.sleep(0.01)
        server.should_exit = True
        await asyncio.wait_for(serving, 5)

    asyncio.run(main())
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "gateway.access"]
    assert [(x["status"], x["outcome"], x["bytes_out"]) for x in lines] == [(status, OUTCOME, 0)]
    assert lines[0]["tokens_charged"] == lines[0]["tokens_reserved"]
    assert body.closed


# ---------------------------------------------------------------- unless_client_leaves

class Connection:
    """A request whose client leaves after `leaves_after` turns of the event loop (None: never)."""

    def __init__(self, leaves_after):
        self.leaves_after = leaves_after

    async def receive(self):
        if self.leaves_after is None:
            await asyncio.sleep(3600)
        for _ in range(self.leaves_after):
            await asyncio.sleep(0)
        return {"type": "http.disconnect"}


async def turns(n, result=None, failure=None):
    for _ in range(n):
        await asyncio.sleep(0)
    if failure:
        raise failure
    return result


def test_the_result_or_the_disconnect_whichever_is_first():
    async def main():
        assert await unless_client_leaves(Connection(None), lambda: turns(3, "x")) == "x"
        assert await unless_client_leaves(Connection(None), lambda: turns(3)) is None      # None is a result as well
        assert await unless_client_leaves(Connection(0), lambda: turns(0, "x")) == "x"     # there before anybody looked
        with pytest.raises(ClientDisconnect):
            await unless_client_leaves(Connection(1), lambda: turns(1000, "x"))
        with pytest.raises(KeyError):                                                       # not an ExceptionGroup
            await unless_client_leaves(Connection(None), lambda: turns(2, failure=KeyError("k")))
    asyncio.run(main())


def test_a_disconnect_at_the_moment_of_the_result_loses_neither():
    """Every order of the two within a few turns: either the caller gets the result, or the work was cancelled."""
    async def main():
        outcomes = set()
        for leaves in range(8):
            for takes in range(8):
                ended = []

                async def work():
                    try:
                        await turns(takes)
                    except asyncio.CancelledError:
                        ended.append("cancelled")
                        raise
                    ended.append("done")
                    return "x"
                try:
                    got = await unless_client_leaves(Connection(leaves), work)
                except ClientDisconnect:
                    got = None
                assert ended == (["done"] if got == "x" else ["cancelled"])
                outcomes.add(got)
        assert outcomes == {"x", None}
        assert not [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    asyncio.run(main())


def test_a_cancelled_caller_cancels_the_work():
    async def main():
        task = asyncio.create_task(unless_client_leaves(Connection(None), lambda: turns(10_000)))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(main())
