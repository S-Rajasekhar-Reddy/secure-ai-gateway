"""Request handlers and the shared gateway state.

Handlers depend only on Starlette types (FastAPI is built on Starlette), so the same functions are
mounted by the FastAPI app in `app.py` and by a plain Starlette app in `asgi.py`.

Request path for /v1/chat/completions and /v1/completions:
    request id -> API key -> content type + size limit -> parse JSON -> model allowed for tenant?
    -> route to upstream -> forward a re-serialized body with fresh headers -> stream the response back
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from .auth import KeyStore
from .config import GatewayConfig, Tenant
from .errors import GatewayError

log = logging.getLogger("gateway.access")

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Response headers worth passing back from the upstream. Everything else (server, hop-by-hop, length
# that no longer matches) is dropped.
_PASS_BACK = ("content-type", "cache-control")


class Gateway:
    """Everything a handler needs: config, key store, one HTTP client per upstream."""

    def __init__(self, cfg: GatewayConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.cfg = cfg
        self.keys = KeyStore(cfg)
        self._transport = transport
        self.clients: dict[str, httpx.AsyncClient] = {}

    async def start(self) -> None:
        for name, up in self.cfg.upstreams.items():
            headers = {}
            if up.api_key_env:
                secret = os.environ.get(up.api_key_env)
                if not secret:
                    raise RuntimeError(f"upstream {name!r}: env var {up.api_key_env} is not set")
                headers["authorization"] = f"Bearer {secret}"
            self.clients[name] = httpx.AsyncClient(
                base_url=up.base_url, headers=headers, transport=self._transport,
                timeout=httpx.Timeout(up.read_timeout_s, connect=up.connect_timeout_s),
                follow_redirects=False, trust_env=False)

    async def stop(self) -> None:
        for c in self.clients.values():
            await c.aclose()


def lifespan_for(gw: Gateway):
    @asynccontextmanager
    async def lifespan(app):
        app.state.gw = gw
        await gw.start()
        try:
            yield
        finally:
            await gw.stop()
    return lifespan


# ---------------------------------------------------------------- helpers

def _request_id(request: Request) -> str:
    rid = request.headers.get("x-request-id", "")
    # Accept a caller's id only if it is safe to log; otherwise mint one (stops log injection).
    return rid if _SAFE_REQUEST_ID.match(rid) else uuid.uuid4().hex


def _access_log(**fields) -> None:
    # Never log prompts, completions or keys: only who, which model, outcome and timing.
    log.info(json.dumps(fields, separators=(",", ":")))


async def _read_json_body(request: Request, limit: int) -> dict:
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise GatewayError(415, "unsupported_media_type", "Content-Type must be application/json.")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise GatewayError(413, "body_too_large", f"Request body exceeds {limit} bytes.")
    buf = bytearray()
    async for chunk in request.stream():  # also enforces the limit when Content-Length is absent or wrong
        buf += chunk
        if len(buf) > limit:
            raise GatewayError(413, "body_too_large", f"Request body exceeds {limit} bytes.")
    try:
        body = json.loads(buf)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise GatewayError(400, "invalid_json", "Request body is not valid JSON.") from None
    if not isinstance(body, dict):
        raise GatewayError(400, "invalid_json", "Request body must be a JSON object.")
    return body


def _authorize_model(gw: Gateway, tenant: Tenant, body: dict) -> str:
    model = body.get("model")
    if not isinstance(model, str) or not model:
        raise GatewayError(400, "missing_model", "Request must include a 'model' string.")
    # Same 404 for "doesn't exist" and "exists but not yours", so tenants can't enumerate other models.
    if model not in tenant.models or model not in gw.cfg.models:
        raise GatewayError(404, "model_not_found", f"Model {model!r} does not exist or is not available to this key.")
    return model


# ---------------------------------------------------------------- handlers

async def healthz(request: Request) -> Response:
    return JSONResponse({"status": "ok"})


async def list_models(request: Request) -> Response:
    gw: Gateway = request.app.state.gw
    rid = _request_id(request)
    try:
        tenant = gw.keys.authenticate(request.headers.get("authorization"))
    except GatewayError as e:
        _access_log(request_id=rid, path="/v1/models", status=e.status, error=e.code)
        return e.response(rid)
    data = [{"id": m, "object": "model", "owned_by": "gateway"} for m in tenant.models]
    _access_log(request_id=rid, tenant=tenant.name, path="/v1/models", status=200)
    return JSONResponse({"object": "list", "data": data}, headers={"x-request-id": rid})


async def proxy_completion(request: Request) -> Response:
    """POST /v1/chat/completions and /v1/completions."""
    gw: Gateway = request.app.state.gw
    rid = _request_id(request)
    path = request.url.path
    t0 = time.perf_counter()
    fields: dict = {"request_id": rid, "path": path}
    try:
        tenant = gw.keys.authenticate(request.headers.get("authorization"))
        fields["tenant"] = tenant.name
        body = await _read_json_body(request, gw.cfg.max_body_bytes)
        model = _authorize_model(gw, tenant, body)
        fields["model"] = model
        route = gw.cfg.models[model]
        if route.upstream_model:
            body["model"] = route.upstream_model
        stream = body.get("stream") is True
        fields["stream"] = stream

        client = gw.clients[route.upstream]
        # Forward the parsed and re-serialized body, never the raw bytes: what the upstream parses is
        # exactly what the gateway checked (no duplicate-key or parser-differential smuggling).
        upstream_req = client.build_request(
            "POST", path, content=json.dumps(body).encode(),
            headers={"content-type": "application/json", "x-request-id": rid,
                     "accept": request.headers.get("accept", "application/json")})
        try:
            upstream = await client.send(upstream_req, stream=True)
        except httpx.TimeoutException:
            raise GatewayError(504, "upstream_timeout", "The model backend timed out.") from None
        except httpx.TransportError:
            raise GatewayError(502, "upstream_unavailable", "The model backend is unavailable.") from None
    except GatewayError as e:
        fields.update(status=e.status, error=e.code, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
        _access_log(**fields)
        return e.response(rid)

    fields.update(status=upstream.status_code, upstream_ttfb_ms=round((time.perf_counter() - t0) * 1000, 1))
    headers = {k: v for k in _PASS_BACK if (v := upstream.headers.get(k))}
    headers["x-request-id"] = rid

    async def relay() -> AsyncIterator[bytes]:
        sent = 0
        try:
            async for chunk in upstream.aiter_bytes():  # decoded: content-encoding is not passed back
                sent += len(chunk)
                yield chunk
        except httpx.HTTPError as e:
            # Headers are already sent, so the status can't change; record it and end the stream.
            fields["error"] = f"upstream_stream_{type(e).__name__}"
        finally:
            fields.update(bytes_out=sent, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
            _access_log(**fields)

    return StreamingResponse(relay(), status_code=upstream.status_code, headers=headers,
                             background=BackgroundTask(upstream.aclose))


ROUTES = [
    ("/healthz", healthz, ["GET"]),
    ("/v1/models", list_models, ["GET"]),
    ("/v1/chat/completions", proxy_completion, ["POST"]),
    ("/v1/completions", proxy_completion, ["POST"]),
]
