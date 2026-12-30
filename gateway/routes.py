"""Every path the gateway serves. Mounted by app.py (FastAPI, deployed) and asgi.py (plain Starlette, tests)."""
from __future__ import annotations

from .handlers import healthz, list_models, proxy_completion
from .mcp import proxy_mcp

ROUTES = [
    ("/healthz", healthz, ["GET"]),
    ("/v1/models", list_models, ["GET"]),
    ("/v1/chat/completions", proxy_completion, ["POST"]),
    ("/v1/completions", proxy_completion, ["POST"]),
    # MCP is POST only. The other methods are routed too, so that they get the Origin check, a log line and an
    # audit event before their 405.
    ("/mcp/{server}", proxy_mcp, ["POST", "GET", "DELETE", "PUT", "PATCH", "OPTIONS", "HEAD"]),
]
