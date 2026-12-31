"""Request handlers and the shared gateway state.

Handlers depend only on Starlette types (FastAPI is built on Starlette), so the same functions are
mounted by the FastAPI app in `app.py` and by a plain Starlette app in `asgi.py`.

Request path for /v1/chat/completions and /v1/completions:
    request id -> API key -> requests/min -> content type + size and time limit -> parse JSON
    -> model allowed for tenant? -> max_tokens policy -> content inspection (secrets/PII)
    -> tokens/min (reserve estimate)
    -> route to upstream -> forward a re-serialized body with fresh headers
    -> stream the response back (output inspection: whole body, or a holdback window for streams)
    -> settle tokens from the response's usage
Each step is a span when tracing is on (gateway/tracing.py). Decisions and the end of every request go to the
audit log when it is on (gateway/audit.py), before the response where one can still be refused.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress

import anyio
import httpx
from opentelemetry.trace import Span, SpanKind
from starlette.background import BackgroundTask
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from .audit import CLIENT_LEFT as _CLIENT_LEFT
from .audit import MODELS_PATH, AuditLog, config_sha256
from .audit import unavailable as audit_unavailable
from .auth import KeyStore
from .config import GatewayConfig, McpServer, Route, Tenant, Upstream
from .errors import GatewayError
from .inspection import inspect_input
from .output_filter import StreamFilter, Unreadable, inspect_response
from .ratelimit import Backend, MemoryBackend, RateLimiter, redis_backend_from_config
from .tracing import RequestTrace, Tracing, add_finding_events, upstream_failed

log = logging.getLogger("gateway.access")
errlog = logging.getLogger("gateway.error")

# The only caller-chosen request ids that are logged as they are: a UUID (8-4-4-4-12) or a ULID. A key or a phone
# number has neither form. Looking for secrets in other ids instead would miss every format nobody thought of.
_LOGGABLE_REQUEST_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-7][0-9a-hjkmnp-tv-z]{25}",
                                  re.IGNORECASE | re.ASCII)
# Response headers worth passing back from the upstream. Everything else (server, hop-by-hop, length
# that no longer matches) is dropped.
_PASS_BACK = ("content-type", "cache-control")
# Upstream statuses replaced by a generic 502: server errors can carry internals (paths, CUDA errors),
# and 401/403 mean the gateway's upstream credentials are wrong, not the caller's key.
_HIDE_UPSTREAM_STATUS = frozenset({401, 403})
# Non-streamed responses are copied into a buffer up to this size to read `usage`. Beyond it, the
# token estimate stands.
_USAGE_BUFFER_MAX = 1_048_576
# Streamed responses are parsed event by event; if no event boundary appears within this many bytes,
# parsing stops and the rest is passed through untouched.
_SSE_EVENT_MAX = 65_536
# An SSE event ends at a blank line; lines may end in CRLF, LF or CR (WHATWG SSE spec). Atomic groups
# keep a CRLF from being read as two line endings.
_SSE_EVENT_END = re.compile(rb"(?>\r\n|\r|\n)(?>\r\n|\r|\n)")
# Upper bound on settling tokens after a response (one Redis round trip normally).
_SETTLE_TIMEOUT_S = 2.0
# Upper bound on closing an upstream response the gateway no longer needs.
_CLOSE_TIMEOUT_S = 2.0
# Logged `status` when it left before any response was sent: nginx's "client closed request". Never sent.
_NO_RESPONSE = 499


class Gateway:
    """Everything a handler needs: config, key store, one HTTP client per upstream."""

    def __init__(self, cfg: GatewayConfig, transport: httpx.AsyncBaseTransport | None = None,
                 limiter_backend: Backend | None = None, span_exporter=None) -> None:
        self.cfg = cfg
        self.tracing = Tracing(cfg.tracing, span_exporter)
        self.audit = AuditLog(cfg.audit, config_sha256(cfg))
        self.keys = KeyStore(cfg)
        self._owned_backend = None  # a backend this gateway created and must close
        if limiter_backend is None and cfg.rate_limit.backend == "memory":
            limiter_backend = MemoryBackend()
        # The Redis backend is created in start(), because it needs the env and the event loop.
        self.limiter = RateLimiter(cfg, limiter_backend) if limiter_backend is not None else None
        self._transport = transport
        self.clients: dict[str, httpx.AsyncClient] = {}
        self.mcp_clients: dict[str, httpx.AsyncClient] = {}

    async def start(self) -> None:
        self.audit.start()  # first: it refuses to start if the log can't be written (on_write_error: closed)
        if self.limiter is None:
            self._owned_backend = redis_backend_from_config(self.cfg)
            self.limiter = RateLimiter(self.cfg, self._owned_backend)
        for name, up in self.cfg.upstreams.items():
            self.clients[name] = self._client(f"upstream {name!r}", up, base_url=up.base_url)
        for name, server in self.cfg.mcp.servers.items():
            self.mcp_clients[name] = self._client(f"MCP server {name!r}", server)
        self.tracing.start()

    def _client(self, what: str, settings: Upstream | McpServer, base_url: str = "") -> httpx.AsyncClient:
        headers = {}
        if settings.api_key_env:
            secret = os.environ.get(settings.api_key_env)
            if not secret:
                raise RuntimeError(f"{what}: env var {settings.api_key_env} is not set")
            headers["authorization"] = f"Bearer {secret}"
        return httpx.AsyncClient(
            base_url=base_url, headers=headers, transport=self._transport,
            timeout=httpx.Timeout(settings.read_timeout_s, connect=settings.connect_timeout_s),
            follow_redirects=False, trust_env=False)

    async def stop(self) -> None:
        for c in (*self.clients.values(), *self.mcp_clients.values()):
            await c.aclose()
        if self._owned_backend is not None:
            await self._owned_backend.aclose()
        await self.audit.stop()
        await self.tracing.stop()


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

def _request_ids(request: Request) -> tuple[str, dict[str, str | int]]:
    """(gateway id, log fields for the caller's id). The gateway always mints its own id and forwards it to vLLM,
    so logs, errors and responses carry an id the gateway knows is unique. The caller's id is only recorded: as it is
    if it is a UUID or a ULID, else as a short hash and a length, because it can hold anything. Whoever knows the id
    can still find its request by the hash."""
    client = request.headers.get("x-request-id", "")
    if not client:
        return uuid.uuid4().hex, {}
    if _LOGGABLE_REQUEST_ID.fullmatch(client):
        return uuid.uuid4().hex, {"client_request_id": client}
    raw = client.encode("latin-1")  # the bytes as sent: Starlette decodes headers as Latin-1
    return uuid.uuid4().hex, {"caller_request_id_sha256": hashlib.sha256(raw).hexdigest()[:12],
                              "caller_request_id_length": len(raw)}


def _access_log(**fields) -> None:
    # Never log prompts, completions or keys: only who, which model, outcome and timing.
    log.info(json.dumps(fields, separators=(",", ":")))


async def _read_body(request: Request, cfg: GatewayConfig) -> bytearray:
    limit = cfg.max_body_bytes
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise GatewayError(415, "unsupported_media_type", "Content-Type must be application/json.")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise GatewayError(413, "body_too_large", f"Request body exceeds {limit} bytes.")
    buf = bytearray()
    timeout = cfg.limits.body_read_timeout_seconds
    with anyio.move_on_after(timeout):
        async for chunk in request.stream():  # also enforces the limit when Content-Length is absent or wrong
            buf += chunk
            if len(buf) > limit:
                raise GatewayError(413, "body_too_large", f"Request body exceeds {limit} bytes.")
        return buf
    # The connection is closed, as after every answer sent before the end of the body (gateway/early_answers.py).
    raise GatewayError(408, "body_read_timeout", f"The request body did not arrive within {timeout:g} seconds.")


async def _read_json_body(request: Request, cfg: GatewayConfig) -> dict:
    buf = await _read_body(request, cfg)
    try:
        body = json.loads(buf)
    except (ValueError, RecursionError):  # also bad UTF-8, too many digits, too deeply nested
        raise GatewayError(400, "invalid_json", "Request body is not valid JSON.") from None
    if not isinstance(body, dict):
        raise GatewayError(400, "invalid_json", "Request body must be a JSON object.")
    return body


def _serialize(body: dict) -> bytes:
    try:
        return json.dumps(body).encode()
    except (ValueError, RecursionError):  # nested just little enough to be parsed, but not to be written again
        raise GatewayError(400, "invalid_json", "Request body is not valid JSON.") from None


def _authorize_model(gw: Gateway, tenant: Tenant, body: dict) -> str:
    model = body.get("model")
    if not isinstance(model, str) or not model:
        raise GatewayError(400, "missing_model", "Request must include a 'model' string.")
    # Same 404 for "doesn't exist" and "exists but not yours", so tenants can't enumerate other models.
    if model not in tenant.models or model not in gw.cfg.models:
        raise GatewayError(404, "model_not_found", f"Model {model!r} does not exist or is not available to this key.")
    return model


def audit_refusal(gw: Gateway, request: Request, e: GatewayError, fields: dict) -> bool:
    """The audit event of a refusal; False if it couldn't be written. Repeated refusals of a caller without a tenant, or of
    a tenant over its limit, are only counted: then `fields` says so and _record_end writes no event either."""
    address = request.client.host if request.client else None
    if "tenant" not in fields:
        fields["client_address"] = address  # for the access log only: the audit log gets a keyed hash
    if gw.audit.only_counted(e, fields, address):
        fields["audit_counted"] = True
        return True
    return gw.audit.refused(e, fields, address)


def _record_end(gw: Gateway, fields: dict, *, audited: bool = True, sent: bool = False) -> GatewayError | None:
    """The end of every request: its audit event and its access-log line. `audited` is False if an earlier
    audit event of this request couldn't be written.

    Returns the 503 to send instead of the response, if the audit log failed and must not (on_write_error:
    closed). With `sent` the response is already out, or nobody is left to get one: nothing to replace."""
    refusal = None

    def refuse() -> None:
        nonlocal refusal
        refusal = audit_unavailable()
        if "error" in fields:
            fields["original_error"] = fields["error"]
        fields.update(original_status=fields.get("status"), status=refusal.status, error=refusal.code)

    replaceable = gw.audit.fail_closed and not sent
    if not audited and replaceable and fields.get("error") != "audit_unavailable":
        refuse()
    if not fields.get("audit_counted") and not gw.audit.completed(fields):
        audited = False
        if replaceable and fields.get("error") != "audit_unavailable":
            refuse()
    if not audited:
        fields["audit_written"] = False
    _access_log(**fields)
    return refusal


def _finish(gw: Gateway, trace: RequestTrace, fields: dict, *, audited: bool = True,
            sent: bool = False) -> GatewayError | None:
    """The end of every completion request: _record_end, and the end of its trace."""
    refusal = _record_end(gw, fields, audited=audited, sent=sent)
    trace.end(fields)
    return refusal


async def _settle(gw: Gateway, trace: RequestTrace, tenant: str, reserved: int, actual: int) -> None:
    """Settle tokens even if the request is being cancelled (client disconnected mid-stream): shielded
    from cancellation, and bounded in time so a stuck backend can't hold the connection open."""
    with trace.span("settle"), anyio.move_on_after(_SETTLE_TIMEOUT_S, shield=True):
        await gw.limiter.settle(tenant, reserved, actual)


def _positive_int(body: dict, key: str) -> int | None:
    v = body.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise GatewayError(400, f"invalid_{key}", f"'{key}' must be a positive integer.")
    return v


def _apply_output_policy(body: dict, route: Route) -> int:
    """Enforce the route's max_tokens default and cap; return the most output tokens the request can use."""
    for key in ("max_tokens", "max_completion_tokens"):
        if key in body and body[key] is None:
            del body[key]
        v = _positive_int(body, key)
        if v is not None and v > route.max_tokens_cap:
            raise GatewayError(400, "max_tokens_too_large",
                               f"'{key}' is {v}; the maximum for this model is {route.max_tokens_cap}.")
    # vLLM uses max_completion_tokens when both are set.
    out = body.get("max_completion_tokens") or body.get("max_tokens")
    if out is None:
        out = body["max_tokens"] = route.default_max_tokens
    sequences = max(_positive_int(body, "n") or 1, _positive_int(body, "best_of") or 1)
    prompt = body.get("prompt")  # /v1/completions accepts a batch of prompts
    if isinstance(prompt, list) and prompt and isinstance(prompt[0], (str, list)):
        sequences *= len(prompt)
    return out * sequences


def _wants_logprobs(body: dict) -> bool:
    # chat: logprobs true / top_logprobs; completions: logprobs as a number (0 still returns tokens)
    lp = body.get("logprobs")
    prompt = body.get("prompt_logprobs")  # vLLM: the same for the prompt; 0 still returns tokens
    return any(x is not None and x is not False for x in (lp, prompt)) or bool(body.get("top_logprobs"))


def _wants_token_ids(body: dict) -> bool:
    return any(body.get(k) is not None and body[k] is not False for k in ("return_token_ids", "return_tokens_as_token_ids"))


def _request_usage_in_stream(body: dict) -> bool:
    """Ask the upstream for a final usage chunk. Returns True if the client didn't ask for it itself
    (then the gateway removes that chunk before it reaches the client)."""
    opts = body.get("stream_options")
    if opts is None:
        body["stream_options"] = {"include_usage": True}
        return True
    if isinstance(opts, dict):
        client_asked = opts.get("include_usage") is True
        body["stream_options"] = {**opts, "include_usage": True}
        return not client_asked
    return False  # malformed: leave it for the upstream to reject


def _usage_tokens(obj, key: str) -> int | None:
    if isinstance(obj, dict) and isinstance(u := obj.get("usage"), dict):
        t = u.get(key)
        if isinstance(t, int) and not isinstance(t, bool) and t >= 0:
            return t
    return None


def _total_tokens(obj) -> int | None:
    return _usage_tokens(obj, "total_tokens")


def _usage_attributes(obj) -> dict[str, int]:
    """The response's token counts under their OpenTelemetry GenAI names."""
    counts = {"gen_ai.usage.input_tokens": _usage_tokens(obj, "prompt_tokens"),
              "gen_ai.usage.output_tokens": _usage_tokens(obj, "completion_tokens")}
    return {k: v for k, v in counts.items() if v is not None}


class _UsageTap:
    """Reads `usage` from the response as it passes through, without holding back the stream."""

    def __init__(self, stream: bool, strip_usage_chunk: bool, output_filter: StreamFilter | None = None) -> None:
        self.stream = stream
        self.strip = strip_usage_chunk
        self.filter = output_filter
        self.total: int | None = None
        self.usage_attributes: dict[str, int] = {}  # for the trace
        self.uninspectable = False  # a streamed event too large to parse while output inspection is on
        self._buf = bytearray()
        self._passthrough = False

    def feed(self, chunk: bytes) -> bytes:
        if not self.stream:
            if not self._passthrough:
                self._buf += chunk
                if len(self._buf) > _USAGE_BUFFER_MAX:
                    self._buf.clear()
                    self._passthrough = True
            return chunk
        if self._passthrough:
            return b"" if self.filter else chunk
        self._buf += chunk
        out = self._drain(final=False)
        if len(self._buf) > _SSE_EVENT_MAX:
            if self.filter is None:
                out += self._buf
            else:
                self.uninspectable = True  # fail closed: never pass on output that wasn't inspected
            self._buf.clear()
            self._passthrough = True
        return bytes(out)

    def _drain(self, final: bool) -> bytearray:
        out = bytearray()
        while m := _SSE_EVENT_END.search(self._buf):
            end = m.end()
            if not final and end == len(self._buf) and self._buf.endswith(b"\r"):
                break  # a trailing CR may be the first half of a CRLF; wait for the next chunk
            event = bytes(self._buf[:end])
            del self._buf[:end]
            if not self._usage_event(event):
                out += self.filter.process(event) if self.filter else event
        return out

    def _usage_event(self, event: bytes) -> bool:
        """Record usage from an SSE event; True if the event should be dropped."""
        if b'"usage"' not in event:
            return False
        data = b"".join(line[5:].strip() for line in event.splitlines() if line.startswith(b"data:"))
        try:
            obj = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        total = _total_tokens(obj)
        if total is None:
            return False
        self.total = total
        self.usage_attributes = _usage_attributes(obj)
        return self.strip and obj.get("choices") == []

    def finish(self) -> bytes:
        if self.stream:
            if self._passthrough:
                rest = b"" if self.filter else bytes(self._buf)
            else:
                out = self._drain(final=True)
                if self.filter:
                    if self._buf.strip() and not self._usage_event(last := bytes(self._buf)):
                        out += self.filter.process(last)  # the stream ended before the blank line that ends an event
                    out += self.filter.flush_events()  # text still held when the stream ended
                    self._buf.clear()
                rest = bytes(out + self._buf)
            self._buf.clear()
            return rest
        if not self._passthrough:
            try:
                obj = json.loads(self._buf)
            except (UnicodeDecodeError, json.JSONDecodeError):
                return b""
            self.total = _total_tokens(obj)
            self.usage_attributes = _usage_attributes(obj)
        return b""


async def unless_client_leaves[T](request: Request, work: Callable[[], Awaitable[T]]) -> T:
    """The result of `work`, which is cancelled if the client leaves before it is done. Then this raises ClientDisconnect, and
    an upstream request in `work` has been closed, which tells the server to stop. The request's body must have been read: the
    next message can then only be the disconnect. A result that is there first counts, even if the client is gone too."""
    result, failure, done = None, None, False

    async def watch() -> None:
        if (await request.receive())["type"] == "http.disconnect":
            tasks.cancel_scope.cancel()

    async with anyio.create_task_group() as tasks:
        tasks.start_soon(watch)
        try:
            result = await work()
            done = True
        except Exception as e:  # raised below: a task group would wrap it in an ExceptionGroup
            failure, done = e, True
        tasks.cancel_scope.cancel()
    if failure is not None:
        raise failure
    if not done:
        raise ClientDisconnect
    return result


class _RelayedResponse(StreamingResponse):
    """A streamed response whose `finish` always runs, however the response ends.

    A `finally` in the relay generator is not enough: if the client is gone before the first byte, the
    generator is never started, so nothing in it runs. `finish` is therefore also the background task,
    and is called once more here, because Starlette skips the background task when `send` fails (servers
    with ASGI spec 2.4 or later). It must do its work only once and must not depend on who calls it.
    `client_left(started)` is called as soon as the client is known to be gone; `started` says whether the
    response headers had been sent by then."""

    def __init__(self, relay: AsyncIterator[bytes], finish: Callable[[], Awaitable[None]],
                 client_left: Callable[[bool], None], status_code: int, headers: dict[str, str]) -> None:
        super().__init__(relay, status_code=status_code, headers=headers, background=BackgroundTask(finish))
        self._finish = finish
        self._client_left = client_left
        self._started = False

    async def listen_for_disconnect(self, receive) -> None:
        await super().listen_for_disconnect(receive)
        self._client_left(self._started)

    async def __call__(self, scope, receive, send) -> None:
        async def tracked_send(message) -> None:
            await send(message)
            if message["type"] == "http.response.start":
                self._started = True

        try:
            await super().__call__(scope, receive, tracked_send)
        except ClientDisconnect:
            self._client_left(self._started)  # handled: nobody is left to tell
        finally:
            await self._finish()


# ---------------------------------------------------------------- handlers

async def healthz(request: Request) -> Response:
    return JSONResponse({"status": "ok"})


async def list_models(request: Request) -> Response:
    gw: Gateway = request.app.state.gw
    rid, client_id = _request_ids(request)
    base = {"request_id": rid, **client_id, "path": MODELS_PATH}
    try:
        tenant = gw.keys.authenticate(request.headers.get("authorization"))
    except GatewayError as e:
        audited = audit_refusal(gw, request, e, base)
        e = _record_end(gw, {**base, "status": e.status, "error": e.code}, audited=audited) or e
        return e.response(rid)
    data = [{"id": m, "object": "model", "owned_by": "gateway"} for m in tenant.models]
    fields = {**base, "tenant": tenant.name, "status": 200}
    if gw.audit.list_only_counted(fields):
        fields["audit_counted"] = True
    if refusal := _record_end(gw, fields):
        return refusal.response(rid)
    return JSONResponse({"object": "list", "data": data}, headers={"x-request-id": rid})


async def proxy_completion(request: Request) -> Response:
    """POST /v1/chat/completions and /v1/completions."""
    rid, client_id = _request_ids(request)
    fields: dict = {"request_id": rid, **client_id, "path": request.url.path}
    gw: Gateway = request.app.state.gw
    trace = gw.tracing.request(request.headers)
    if trace.trace_id:
        fields["trace_id"] = trace.trace_id
    try:
        response = await _proxy(request, rid, fields, trace)
    except ClientDisconnect:
        # The client left while sending its request, so nothing was forwarded or reserved; or while the model was
        # working, and _proxy has settled that. There is nobody to answer: the response below only satisfies the server.
        fields.update(status=_NO_RESPONSE, outcome=_CLIENT_LEFT)
        _finish(gw, trace, fields, sent=True)
        response = Response(status_code=400)
    except Exception:
        # Anything unexpected: OpenAI-shaped 500 and still one access-log line. A token reservation is
        # kept (conservative) once the request may have been sent; before that, _proxy has refunded it.
        errlog.exception("unhandled error (request_id=%s)", rid)
        fields.update(status=500, error="internal_error")
        e = _finish(gw, trace, fields) or GatewayError(500, "internal_error", "Internal gateway error.")
        response = e.response(rid)
    if trace.trace_id:
        response.headers["x-trace-id"] = trace.trace_id
    return response


def _inspect_input(gw: Gateway, trace: RequestTrace, body: dict, policy, fields: dict) -> None:
    """Inspect (and redact) the request text; adds what it found to the access-log fields."""
    with trace.span("inspection.input") as span:
        try:
            found = inspect_input(body, policy, gw.cfg.inspection.injection_threshold).log_fields()
        except GatewayError as e:
            add_finding_events(span, e.log_fields)  # blocked: the findings are on the error
            raise
        add_finding_events(span, found)
    fields.update(found)
    if not gw.audit.inspected("input", fields) and gw.audit.fail_closed:
        raise audit_unavailable()


async def _proxy(request: Request, rid: str, fields: dict, trace: RequestTrace) -> Response:
    gw: Gateway = request.app.state.gw
    path = request.url.path
    t0 = time.perf_counter()
    tenant: Tenant | None = None
    reserved = 0
    rl_headers: dict[str, str] = {}
    try:
        gw.audit.require()
        with trace.span("auth"):
            tenant = gw.keys.authenticate(request.headers.get("authorization"))
        fields["tenant"] = tenant.name
        # Requests/min first, before reading the body: floods are refused without parsing anything.
        with trace.span("ratelimit.requests"):
            rl_headers.update(await gw.limiter.check_requests(tenant.name))
        body = await _read_json_body(request, gw.cfg)
        model = _authorize_model(gw, tenant, body)
        fields["model"] = model
        route = gw.cfg.models[model]
        max_output = _apply_output_policy(body, route)
        # Content inspection before the token estimate, so the estimate uses the redacted text.
        if (policy := gw.cfg.input_policy_for(tenant)) is not None:
            _inspect_input(gw, trace, body, policy, fields)
        if gw.cfg.output_policy_for(tenant) is not None:
            # Both list every generated token, so they would carry the text output inspection redacts.
            if _wants_logprobs(body):
                raise GatewayError(400, "logprobs_not_supported",
                                   "logprobs can't be returned while output inspection is on for this key.")
            if _wants_token_ids(body):
                raise GatewayError(400, "token_ids_not_supported",
                                   "Token ids can't be returned while output inspection is on for this key.")
        if route.upstream_model:
            body["model"] = route.upstream_model
        stream = body.get("stream") is True
        fields["stream"] = stream
        strip_usage = _request_usage_in_stream(body) if stream else False

        # Forward the parsed and re-serialized body, never the raw bytes: what the upstream parses is
        # exactly what the gateway checked (no duplicate-key or parser-differential smuggling).
        payload = _serialize(body)
        # Up-front estimate: ~4 bytes per token for the prompt (the JSON overhead makes it generous),
        # plus the most output the request can produce. Settled from `usage` afterwards.
        estimate = len(payload) // 4 + 1 + max_output
        with trace.span("ratelimit.tokens"):
            rl_headers.update(await gw.limiter.reserve_tokens(tenant.name, estimate))
        reserved = estimate
        fields["tokens_reserved"] = estimate

        client = gw.clients[route.upstream]
        # Stays open until the response body has ended, so the model server's span fits inside it.
        up_span = trace.open("upstream", SpanKind.CLIENT)
        up_span.set_attributes({"gateway.upstream": route.upstream,
                                "gen_ai.request.model": route.upstream_model or model})
        try:
            upstream_req = _upstream_request(client, path, payload, request, rid, trace, up_span)
        except Exception:
            await _settle(gw, trace, tenant.name, reserved, 0)  # never sent, so nothing can be generated
            fields["tokens_charged"] = 0
            raise
        try:
            # A model server sends the headers of a non-streamed answer when it is done with it, so this can take long.
            upstream = await unless_client_leaves(request, lambda: _send_upstream(client, upstream_req, up_span))
        except ClientDisconnect:
            await _abandoned(gw, trace, tenant, reserved, fields, t0, up_span)
            raise
        except GatewayError as e:
            upstream_failed(up_span, e.code)
            trace.close(up_span)
            raise
    except GatewayError as e:
        if reserved and tenant is not None:
            await _settle(gw, trace, tenant.name, reserved, 0)  # nothing was generated
            fields["tokens_charged"] = 0
        audited = audit_refusal(gw, request, e, fields)
        fields.update(e.log_fields)
        fields.update(status=e.status, error=e.code, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
        e = _finish(gw, trace, fields, audited=audited) or e
        if e.status != 429:
            e.headers = {**rl_headers, **e.headers}
        return e.response(rid)

    status = upstream.status_code
    fields.update(status=status, upstream_ttfb_ms=round((time.perf_counter() - t0) * 1000, 1))
    headers = {k: v for k in _PASS_BACK if (v := upstream.headers.get(k))}
    headers.update(rl_headers)
    headers["x-request-id"] = rid
    out_policy = gw.cfg.output_policy_for(tenant) if status == 200 else None
    if out_policy is not None and not stream:
        return await _inspected_response(gw, request, upstream, tenant, reserved, out_policy, rid, fields,
                                         headers, t0, trace, up_span)
    out_filter = (StreamFilter(out_policy, gw.cfg.inspection.stream_holdback_chars)
                  if out_policy is not None and stream else None)
    tap = _UsageTap(stream=stream and status == 200, strip_usage_chunk=strip_usage, output_filter=out_filter)

    sent = 0
    relayed = finishing = unsent = False

    def client_left(started: bool) -> None:
        nonlocal unsent
        if relayed:  # http.disconnect also arrives after a complete response
            return
        fields["outcome"] = _CLIENT_LEFT
        if not started:
            unsent = True
            fields.update(status=_NO_RESPONSE, upstream_status=status)

    async def finish() -> None:
        """The end of the request: settle, log, end the trace, close the upstream. Runs once, shielded
        from cancellation, from whichever comes first: the end of the relay or the end of the response."""
        nonlocal finishing
        if finishing:
            return
        finishing = True
        with anyio.CancelScope(shield=True):
            up_span.set_attributes(tap.usage_attributes)
            trace.close(up_span)
            # Upstream 4xx: nothing generated, refund. Otherwise charge the real usage if it arrived,
            # else keep the estimate (e.g. the client disconnected before the usage chunk).
            actual = 0 if status >= 400 else (tap.total if tap.total is not None else reserved)
            await _settle(gw, trace, tenant.name, reserved, actual)
            audited = True
            if out_filter is not None:
                found = out_filter.report.log_fields()
                fields.update(found)
                add_finding_events(trace.root, found)
                audited = gw.audit.inspected("output", fields)
                if out_filter.dropped:
                    fields["output_events_dropped"] = out_filter.dropped
            if tap.uninspectable:
                fields["error"] = "output_uninspectable"
            fields.update(tokens_charged=actual, bytes_out=0 if unsent else sent,
                          latency_ms=round((time.perf_counter() - t0) * 1000, 1))
            _finish(gw, trace, fields, audited=audited, sent=True)
            # Already closed after a complete response. After a disconnect this is what tells the model
            # server to stop generating.
            with anyio.move_on_after(_CLOSE_TIMEOUT_S), suppress(httpx.HTTPError):
                await upstream.aclose()

    async def relay() -> AsyncIterator[bytes]:
        nonlocal sent, relayed
        try:
            async for chunk in upstream.aiter_bytes():  # decoded: content-encoding is not passed back
                if out := tap.feed(chunk):
                    sent += len(out)
                    yield out
            if rest := tap.finish():
                sent += len(rest)
                yield rest
            relayed = True
        except httpx.HTTPError as e:
            # Headers are already sent, so the status can't change; record it and end the stream.
            fields["error"] = f"upstream_stream_{type(e).__name__}"
            upstream_failed(up_span, type(e).__name__)
        finally:
            await finish()

    return _RelayedResponse(relay(), finish, client_left, status_code=status, headers=headers)


async def _abandoned(gw: Gateway, trace: RequestTrace, tenant: Tenant, reserved: int, fields: dict, t0: float,
                     up_span: Span) -> None:
    """The client left before the answer was there, and the model was told to stop. The estimate is charged, as for a stream
    that is left early: the tokens generated so far aren't known."""
    trace.close(up_span)
    await _settle(gw, trace, tenant.name, reserved, reserved)
    fields.update(tokens_charged=reserved, bytes_out=0, latency_ms=round((time.perf_counter() - t0) * 1000, 1))


def _upstream_request(client: httpx.AsyncClient, path: str, payload: bytes, request: Request, rid: str,
                      trace: RequestTrace, up_span: Span) -> httpx.Request:
    # As sent, in bytes: header values may hold non-ASCII bytes, which httpx refuses to encode from a str.
    accept = next((v for k, v in request.headers.raw if k == b"accept"), b"application/json")
    return client.build_request(
        "POST", path, content=payload,
        headers={"content-type": "application/json", "x-request-id": rid, "accept": accept,
                 **trace.headers_for(up_span)})


async def _send_upstream(client: httpx.AsyncClient, upstream_req: httpx.Request, up_span: Span) -> httpx.Response:
    """Send the request upstream; returns once the response headers are in. Raises GatewayError if the
    upstream can't be reached or its answer must not be passed on."""
    try:
        upstream = await client.send(upstream_req, stream=True)
    except httpx.TimeoutException:
        raise GatewayError(504, "upstream_timeout", "The model backend timed out.") from None
    except httpx.TransportError:
        raise GatewayError(502, "upstream_unavailable", "The model backend is unavailable.") from None
    up_span.set_attribute("http.response.status_code", upstream.status_code)
    if upstream.status_code >= 500 or upstream.status_code in _HIDE_UPSTREAM_STATUS:
        await upstream.aclose()
        raise GatewayError(502, "upstream_error", "The model backend returned an error.",
                           log_fields={"upstream_status": upstream.status_code})
    if upstream.status_code >= 400:
        upstream_failed(up_span, str(upstream.status_code))
    return upstream


async def _inspected_response(gw: Gateway, request: Request, upstream: httpx.Response, tenant: Tenant,
                              reserved: int, policy, rid: str, fields: dict, headers: dict, t0: float,
                              trace: RequestTrace, up_span: Span) -> Response:
    """Non-streamed 200 with output inspection: read the whole body, scan it, then send it. Fails closed
    (502) if the body is too large to hold, isn't JSON or isn't a completion, because it couldn't be inspected."""
    buf, problem = bytearray(), None

    async def read() -> str | None:
        async for chunk in upstream.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > _USAGE_BUFFER_MAX:
                return "too_large"
    try:
        problem = await unless_client_leaves(request, read)
    except ClientDisconnect:
        fields["upstream_status"] = upstream.status_code
        await _abandoned(gw, trace, tenant, reserved, fields, t0, up_span)
        raise
    except httpx.HTTPError as e:
        problem = f"upstream_stream_{type(e).__name__}"
        upstream_failed(up_span, type(e).__name__)
    finally:
        with anyio.move_on_after(_CLOSE_TIMEOUT_S, shield=True), suppress(httpx.HTTPError):
            await upstream.aclose()
    body = found = payload = None
    if problem is None:
        problem = "not_json"
        try:
            body = json.loads(buf)
            if isinstance(body, dict):
                found = inspect_response(body, policy).log_fields()
                payload = json.dumps(body).encode()
        except Unreadable:
            problem = "unexpected_shape"
        except (ValueError, RecursionError):  # also bad UTF-8, too many digits, too deeply nested
            pass
    up_span.set_attributes(_usage_attributes(body))
    trace.close(up_span)
    gone = await request.is_disconnected()  # the client left as the answer arrived
    if gone:
        fields.update(status=_NO_RESPONSE, upstream_status=upstream.status_code, outcome=_CLIENT_LEFT)
    total = _total_tokens(body)
    actual = total if total is not None else reserved  # it may have been generated: keep the estimate
    await _settle(gw, trace, tenant.name, reserved, actual)
    if payload is None:
        fields.update(status=_NO_RESPONSE if gone else 502, error="output_uninspectable", detail=problem,
                      output_answers_withheld=1, tokens_charged=actual,
                      latency_ms=round((time.perf_counter() - t0) * 1000, 1))
        e = _finish(gw, trace, fields, sent=gone) or GatewayError(
            502, "output_uninspectable", "The model response could not be inspected.",
            headers={k: v for k, v in headers.items() if k.startswith("x-ratelimit")})
        return e.response(rid)
    fields.update(found)
    add_finding_events(trace.root, found)
    audited = gw.audit.inspected("output", fields)
    fields.update(tokens_charged=actual, bytes_out=0 if gone else len(payload),
                  latency_ms=round((time.perf_counter() - t0) * 1000, 1))
    if refusal := _finish(gw, trace, fields, audited=audited, sent=gone):
        return refusal.response(rid)  # an answer that can't be recorded isn't given
    headers["content-type"] = "application/json"
    return Response(payload, status_code=200, headers=headers)
