"""FastAPI app (what you run). Start with:

    GATEWAY_CONFIG=config/gateway.yaml uvicorn gateway.app:app --host 0.0.0.0 --port 8080
"""
from __future__ import annotations

import logging

import httpx
from fastapi import FastAPI

from .config import GatewayConfig, load_config
from .handlers import ROUTES, Gateway, lifespan_for


def create_app(cfg: GatewayConfig | None = None, transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    gw = Gateway(cfg or load_config(), transport=transport)
    # The API docs pages are off: this is a proxy, and its public contract is the OpenAI API.
    app = FastAPI(title="secure-ai-gateway", lifespan=lifespan_for(gw), docs_url=None, redoc_url=None, openapi_url=None)
    for path, endpoint, methods in ROUTES:
        app.add_api_route(path, endpoint, methods=methods, include_in_schema=False)
    return app


def _app_from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    return create_app()


def __getattr__(name: str):
    # `uvicorn gateway.app:app` builds the app on first access, so importing this module
    # (e.g. in tests) doesn't require a config file.
    if name == "app":
        return _app_from_env()
    raise AttributeError(name)
