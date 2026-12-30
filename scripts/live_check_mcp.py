"""Live check of the MCP proxy with the official Python SDK's client, against deploy/mcp-demo/server.py.

    GATEWAY_KEY=... GATEWAY_KEY_LIMITED=... python scripts/live_check_mcp.py

GATEWAY_URL is the proxy's base (default http://localhost:8080/mcp), MCP_SERVER the server's name in the gateway's
config (default demo-tools). Tool rules expected for that server:

    GATEWAY_KEY           allow: ["*"]
    GATEWAY_KEY_LIMITED   allow: [echo, add, count, fail, region_status, "read_*"]   deny: ["read_secret*", "delete_*"]

Checks what each key can see and call, that a denied delete_everything never reaches the server, and that the SDK's
client shows the gateway's own errors. With REQUESTS_FILE set, writes one JSON line per request there, with the ids
from the response headers, for scripts/mcp_check.py to look up in the audit log and in Tempo.
"""
import asyncio
import json
import os
import sys

import httpx2
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

BASE = os.environ.get("GATEWAY_URL", "http://localhost:8080/mcp").rstrip("/")
SERVER = os.environ.get("MCP_SERVER", "demo-tools")
KEY, LIMITED = os.environ["GATEWAY_KEY"], os.environ["GATEWAY_KEY_LIMITED"]
TOOL_NOT_PERMITTED = -31403
ALL = {"echo", "add", "read_note", "read_secret_note", "region_status", "count", "fail", "delete_everything"}
failures = []
requests = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")
    if not ok:
        failures.append(name)


class Connection:
    """`async with Connection(key) as client`: an SDK client that sends the gateway key."""

    def __init__(self, key, server=SERVER, mode="auto"):
        async def note(response):
            sent, got = response.request.headers, response.headers
            requests.append({"who": {KEY: "full", LIMITED: "limited"}.get(key), "server": server,
                             "method": sent.get("mcp-method"), "name": sent.get("mcp-name"),
                             "status": response.status_code, "request_id": got.get("x-request-id"),
                             "trace_id": got.get("x-trace-id")})
        self._http = httpx2.AsyncClient(headers={"authorization": f"Bearer {key}"}, timeout=20,
                                        event_hooks={"response": [note]})
        self._client = Client(streamable_http_client(f"{BASE}/{server}", http_client=self._http), mode=mode)

    async def __aenter__(self):
        await self._http.__aenter__()
        return await self._client.__aenter__()

    async def __aexit__(self, *exc):
        try:
            return await self._client.__aexit__(*exc)
        finally:
            await self._http.__aexit__(None, None, None)


async def error_of(call):
    try:
        await call
    except MCPError as e:
        return e
    return None


def flat(e):
    return [x for sub in e.exceptions for x in flat(sub)] if isinstance(e, BaseExceptionGroup) else [e]


async def shown_as(key, server=SERVER):
    """What a program using the SDK sees when the gateway refuses it: (error code, text)."""
    try:
        async with Connection(key, server, mode="2026-07-28") as c:
            await c.list_tools()
    except Exception as e:
        [e] = flat(e)
        return getattr(e, "code", None), f"{type(e).__name__}: {e}"
    return None, "no error"


async def deletions(client):
    result = await client.call_tool("delete_everything", {})
    return int(result.content[0].text.rsplit(" ", 1)[1])


async def main():
    async with Connection(KEY) as full, Connection(LIMITED) as limited:
        check("1 protocol version", full.protocol_version == limited.protocol_version == "2026-07-28",
              full.protocol_version)
        seen = {t.name for t in (await full.list_tools()).tools}
        check("2 `*` sees every tool", seen == ALL, f"{len(seen)} tools")
        seen = {t.name for t in (await limited.list_tools()).tools}
        check("3 limited key sees only its tools", seen == ALL - {"delete_everything", "read_secret_note"},
              f"{len(seen)} tools")

        result = await limited.call_tool("echo", {"text": "h\u00e9llo"})
        check("4 allowed call", not result.is_error and result.content[0].text == "h\u00e9llo")
        result = await limited.call_tool("read_note", {"name": "a"})
        check("5 allowed by a prefix", not result.is_error)
        result = await limited.call_tool("region_status", {"region": "eu"})
        check("6 Mcp-Param header passes", not result.is_error and result.content[0].text == "eu: ok")
        steps = []

        async def progress(done, total, message):
            steps.append(done)
        result = await limited.call_tool("count", {"to": 3}, progress_callback=progress)
        check("7 streamed answer with progress", not result.is_error and steps == [1, 2, 3], str(steps))
        result = await limited.call_tool("fail", {})
        check("8 a tool's own failure is a result", result.is_error is True)

        before = await deletions(full)
        denied = await error_of(limited.call_tool("delete_everything", {}))
        after = await deletions(full)
        check("9 delete_everything denied", denied is not None and denied.code == TOOL_NOT_PERMITTED, repr(denied))
        check("9 and never reached the server", after == before + 1, f"calls {before} -> {after}")
        denied = await error_of(limited.call_tool("read_secret_note", {}))
        check("10 deny wins over read_*", denied is not None and denied.code == TOOL_NOT_PERMITTED, repr(denied))
        denied = await error_of(limited.call_tool("no_such_tool", {}))
        check("11 unknown tool looks the same", denied is not None and denied.code == TOOL_NOT_PERMITTED, repr(denied))
        check("12 still usable after a denial", (await limited.call_tool("add", {"a": 2, "b": 3})).content[0].text == "5")

    for name, want, args in (("13 wrong key", -31401, ("sk-gw-wrong",)),
                             ("14 unknown server", -31404, (KEY, "no-such-server"))):
        code, text = await shown_as(*args)
        check(f"{name}: the SDK shows the gateway's error", code == want, f"{code} {text}")


asyncio.run(main())
if path := os.environ.get("REQUESTS_FILE"):
    with open(path, "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in requests)
print(f"\n{'ALL PASSED' if not failures else 'FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
