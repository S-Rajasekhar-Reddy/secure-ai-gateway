"""A tiny async Redis client for tests: just enough RESP for EVAL and a few commands.

The gateway uses redis-py in production; this lets the Lua script run against a real redis-server
where redis-py isn't installed. It opens a connection per command, so it works from any event loop
(Starlette's TestClient runs the app in its own loop).
"""
from __future__ import annotations

import asyncio


class RedisError(Exception):
    pass


def _encode(*args) -> bytes:
    parts = [b"*%d\r\n" % len(args)]
    for a in args:
        b = a if isinstance(a, bytes) else str(a).encode()
        parts.append(b"$%d\r\n%s\r\n" % (len(b), b))
    return b"".join(parts)


async def _read(r: asyncio.StreamReader):
    line = (await r.readline())[:-2]
    kind, rest = line[:1], line[1:]
    if kind == b"+":
        return rest
    if kind == b"-":
        raise RedisError(rest.decode())
    if kind == b":":
        return int(rest)
    if kind == b"$":
        n = int(rest)
        if n < 0:
            return None
        data = await r.readexactly(n + 2)
        return data[:-2]
    if kind == b"*":
        n = int(rest)
        return None if n < 0 else [await _read(r) for _ in range(n)]
    raise RedisError(f"unexpected reply {line!r}")


class MiniRedis:
    def __init__(self, host: str = "127.0.0.1", port: int = 6379) -> None:
        self.host, self.port = host, port

    async def execute(self, *args):
        reader, writer = await asyncio.open_connection(self.host, self.port)
        try:
            writer.write(_encode(*args))
            await writer.drain()
            return await _read(reader)
        finally:
            writer.close()

    async def eval(self, script: str, numkeys: int, *keys_and_args):
        return await self.execute("EVAL", script, numkeys, *keys_and_args)

    async def aclose(self) -> None:
        pass
