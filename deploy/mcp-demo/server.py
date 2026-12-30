"""A small MCP server for testing the gateway's tool rules, on the official Python SDK 2.x.

Every tool is harmless. `delete_everything` only counts its calls, so a check can show that a denied call never
got here. Listens on 127.0.0.1:8000 (HOST, PORT). In a cluster the SDK also has to be told the names it is reached
by, or it refuses requests as DNS rebinding:

    ALLOWED_HOSTS=mcp-demo.default.svc.cluster.local:8000 HOST=0.0.0.0 python server.py
"""
import os
from typing import Annotated

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import Field

server = MCPServer("mcp-demo", version="1", instructions="Harmless tools for testing the gateway.")
_deletions = 0


@server.tool()
def echo(text: str) -> str:
    """Return the text."""
    return text


@server.tool()
def add(a: int, b: int) -> int:
    """Add two integers."""
    return a + b


@server.tool()
def read_note(name: str) -> str:
    """Return a made-up note."""
    return f"This is the note {name!r}."


@server.tool()
def read_secret_note() -> str:
    """Return a note that a deny rule should keep from a tenant with `read_*`."""
    return "Nothing secret here."


@server.tool()
def region_status(region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})]) -> str:
    """A tool whose argument the client repeats in an `Mcp-Param-Region` header."""
    return f"{region}: ok"


@server.tool()
async def count(to: int, ctx: Context) -> str:
    """Count with progress notifications, so the answer is a stream."""
    for i in range(1, min(to, 20) + 1):
        await ctx.report_progress(i, to)
    return "done"


@server.tool()
def fail() -> str:
    """Always fail."""
    raise ValueError("this tool always fails")


@server.tool()
def delete_everything() -> str:
    """Delete nothing, and say how often this was called."""
    global _deletions
    _deletions += 1
    return f"deleted nothing, call {_deletions}"


def create_app(allowed_hosts: list[str] | None = None):
    hosts = ["127.0.0.1:*", "localhost:*", *(allowed_hosts or [])]
    return server.streamable_http_app(stateless_http=True,
                                      transport_security=TransportSecuritySettings(allowed_hosts=hosts))


if __name__ == "__main__":
    extra = [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()]
    uvicorn.run(create_app(extra), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")))
