"""The other side of scripts/bench_overhead.py: a model server that always takes the same time, and a sink for traces.

It answers after 50 ms: a whole answer, or a stream of 100 pieces, 5 ms apart. Both have the same 500 characters of ordinary text, in
which the gateway finds nothing. A second process of the same app takes the gateway's spans and audit checkpoints (OTLP/HTTP), counts
the spans and throws both away. Plain ASGI, because its own work must not show in the measurement."""
import asyncio
import json

DELAY_S, PIECES, GAP_S = 0.050, 100, 0.005
TEXT = ("The maintenance window went well. We replaced the two switches in the north rack, moved the management network to its "
        "own segment and tested the failover twice. Traffic came back within a few seconds both times, and no alarms were "
        "raised. One cable was labelled wrongly, so we corrected the plan and the photo next to the door. The old switches are "
        "in the store room until the supplier collects them. Next week we will do the same in the south rack, where there "
        "is less room to work, so please keep the evening free.")[:500]
USAGE = {"prompt_tokens": 400, "completion_tokens": PIECES, "total_tokens": 400 + PIECES}
SIZE = len(TEXT) // PIECES


def _json(obj) -> bytes:
    return json.dumps({"id": "chatcmpl-bench", "created": 1, "model": "bench", **obj}).encode()


def _event(delta: dict, finish=None) -> bytes:
    return b"data: " + _json({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}) + b"\n\n"


WHOLE = _json({"object": "chat.completion",
               "choices": [{"index": 0, "message": {"role": "assistant", "content": TEXT}, "finish_reason": "stop"}], "usage": USAGE})
EVENTS = [_event({"content": TEXT[i * SIZE:(i + 1) * SIZE], **({"role": "assistant"} if i == 0 else {})},
                 "stop" if i == PIECES - 1 else None) for i in range(PIECES)]
END = b"data: " + _json({"object": "chat.completion.chunk", "choices": [], "usage": USAGE}) + b"\n\ndata: [DONE]\n\n"
spans = 0


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            await send({"type": message["type"] + ".complete"})
            if message["type"] == "lifespan.shutdown":
                return
    body, more = b"", True
    while more:
        message = await receive()
        body, more = body + message.get("body", b""), message.get("more_body", False)

    async def answer(data: bytes, kind=b"application/json") -> None:
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", kind), (b"content-length", str(len(data)).encode())]})
        await send({"type": "http.response.body", "body": data})

    if scope["path"].startswith("/v1/chat"):
        await _complete(json.loads(body).get("stream") is True, answer, send)
    elif scope["path"] == "/v1/traces":
        _count(body)
        await answer(b"", b"application/x-protobuf")
    elif scope["path"] == "/spans":
        await answer(json.dumps(spans).encode())
    else:  # audit checkpoints, health
        await answer(b"", b"application/x-protobuf")


def _count(body: bytes) -> None:
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
    global spans
    spans += sum(len(s.spans) for r in ExportTraceServiceRequest.FromString(body).resource_spans for s in r.scope_spans)


async def _complete(stream: bool, answer, send) -> None:
    loop = asyncio.get_running_loop()
    start = loop.time() + DELAY_S
    await asyncio.sleep(DELAY_S)
    if not stream:
        return await answer(WHOLE)
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
    for i, event in enumerate(EVENTS):
        if (wait := start + i * GAP_S - loop.time()) > 0:  # by the clock, so that being late once doesn't add up
            await asyncio.sleep(wait)
        await send({"type": "http.response.body", "body": event, "more_body": True})
    await send({"type": "http.response.body", "body": END})
