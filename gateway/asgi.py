"""The same handlers mounted on plain Starlette (no FastAPI). Used by the test suite to check the
handlers independently of FastAPI; `app.py` is what you deploy."""
from __future__ import annotations

import httpx
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.routing import Route

from .config import GatewayConfig
from .early_answers import CloseAfterEarlyAnswer
from .handlers import Gateway, lifespan_for
from .ratelimit import Backend
from .routes import ROUTES


def create_starlette_app(cfg: GatewayConfig, transport: httpx.AsyncBaseTransport | None = None,
                         limiter_backend: Backend | None = None, span_exporter=None) -> Starlette:
    gw = Gateway(cfg, transport=transport, limiter_backend=limiter_backend, span_exporter=span_exporter)
    return Starlette(routes=[Route(p, e, methods=m) for p, e, m in ROUTES], lifespan=lifespan_for(gw),
                     middleware=[Middleware(CloseAfterEarlyAnswer)])
