"""Answers sent before the request's body has been read: a bad key, a rate limit, a body that is too large.

The server would keep such a connection open for as long as the client keeps sending, so these answers say
`Connection: close`. Closing at once has a cost: a client that is still sending may get a connection error instead of the
answer (measured 31 Dec on loopback: 3 of 20 requests with a 1 MB body). So the rest of the body is read and thrown away
first, within the limits below.
"""
from __future__ import annotations

import anyio

_DRAIN_SECONDS = 1.0
_DRAIN_BYTES = 4_000_000


def _has_body(headers) -> bool:
    return any(k == b"transfer-encoding" or k == b"content-length" and v.strip() != b"0" for k, v in headers)


class CloseAfterEarlyAnswer:
    """ASGI middleware around every route, 404s for unknown paths included."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not _has_body(scope["headers"]):
            return await self.app(scope, receive, send)
        body_read = early = drain = False

        async def tracked_receive():
            nonlocal body_read
            message = await receive()
            body_read = body_read or not message.get("more_body")  # also when the client has left
            return message

        async def closing_send(message) -> None:
            nonlocal early, drain
            if message["type"] == "http.response.start" and not body_read:
                early = True
                drain = message["status"] != 408  # it has already waited for the body
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"connection"]
                message = {**message, "headers": [*headers, (b"connection", b"close")]}
            elif early and drain and message["type"] == "http.response.body" and not message.get("more_body"):
                await send({**message, "more_body": True})  # the whole answer; its end closes the connection
                await _drain(receive)
                message = {"type": "http.response.body", "body": b""}
            await send(message)

        await self.app(scope, tracked_receive, closing_send)


async def _drain(receive) -> None:
    left = _DRAIN_BYTES
    with anyio.move_on_after(_DRAIN_SECONDS):
        while left > 0 and (message := await receive()).get("more_body"):
            left -= len(message.get("body", b""))
