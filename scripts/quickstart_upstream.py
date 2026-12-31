"""The model behind `make quickstart`: scripts/bench_upstream.py with two short answers of its own instead of the bench's text.

There is no model here. A question with the word "contact" gets a sentence with an email address in it, anything else a greeting.
Streams come in pieces of 5 characters, so the address is split over several events, as a real model's would be."""
import asyncio
import json

import bench_upstream as bench

GREETING = "Hello from the quickstart's fake model. Your request passed the gateway."
CONTACT = "Please write to priya.nair@example.com, she looks after the north rack."
PIECE = 5


def _named(data: bytes) -> bytes:
    return data.replace(b'"model": "bench"', b'"model": "demo"')


async def app(scope, receive, send):
    if not scope.get("path", "").startswith("/v1/chat"):
        return await bench.app(scope, receive, send)
    body, more = b"", True
    while more:
        message = await receive()
        body, more = body + message.get("body", b""), message.get("more_body", False)
    request = json.loads(body)
    text = CONTACT if "contact" in str(request["messages"][-1]["content"]).lower() else GREETING
    pieces = [text[i:i + PIECE] for i in range(0, len(text), PIECE)]
    usage = {"prompt_tokens": 10, "completion_tokens": len(pieces), "total_tokens": 10 + len(pieces)}
    stream = request.get("stream") is True
    await asyncio.sleep(bench.DELAY_S)
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"text/event-stream" if stream else b"application/json")]})
    if not stream:
        answer = {"object": "chat.completion", "usage": usage,
                  "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
        return await send({"type": "http.response.body", "body": _named(bench._json(answer))})
    for i, piece in enumerate(pieces):
        event = bench._event({"content": piece, **({"role": "assistant"} if i == 0 else {})}, "stop" if i == len(pieces) - 1 else None)
        await send({"type": "http.response.body", "body": _named(event), "more_body": True})
        await asyncio.sleep(bench.GAP_S)
    last = _named(bench._json({"object": "chat.completion.chunk", "choices": [], "usage": usage}))
    await send({"type": "http.response.body", "body": b"data: " + last + b"\n\ndata: [DONE]\n\n"})
