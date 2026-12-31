"""MCP proxy: POST /mcp/{server} in front of configured MCP servers (docs/design.md, phase 6).

Speaks MCP 2026-07-28 over Streamable HTTP only: no sessions, one JSON-RPC request per POST. Request path:
    request id -> Origin -> HTTP method -> API key -> requests/min (shared with chat)
    -> server allowed for tenant? -> content type + size and time limit -> parse JSON -> one JSON-RPC request
    -> protocol version -> headers match the body -> method allowed for tenant? -> tool allowed (tools/call)?
    -> forward a re-serialized body, with the MCP headers rebuilt from it and the gateway's trace context
    -> relay the response (JSON or SSE): unchanged, except that tools/list is cut down to the allowed tools

MCP repeats the version, method and tool name in headers so that proxies can act on them. A server that trusts
the body while a proxy trusts the headers can be tricked, so the two must agree here, and what is sent on is
derived from the body alone.

Every error has a JSON-RPC body; its HTTP status and headers (Retry-After, x-ratelimit-*) are the same as for chat.

Every refusal is an `mcp.denied` audit event with one of the reasons below (a bad key and a rate limit keep their
own events, auth.denied and ratelimit.denied); every request ends in `request.completed`. Tool arguments and
results are not logged or audited, and a denied tool's name only if a configured rule names it
(mcp_tools.log_fields).
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import time
from collections.abc import AsyncIterator
from contextlib import suppress
from typing import get_args

import anyio
import httpx
from opentelemetry.trace import Span, SpanKind
from starlette.requests import ClientDisconnect, Request
from starlette.responses import Response

from .audit import CLIENT_LEFT
from .audit import unavailable as audit_unavailable
from .config import McpMethod, Tenant, ToolRules
from .errors import GatewayError, RpcError
from .handlers import (_CLOSE_TIMEOUT_S, _HIDE_UPSTREAM_STATUS, _NO_RESPONSE, Gateway, _finish, _read_body,
                       _RelayedResponse, _request_ids, audit_refusal, errlog, unless_client_leaves)
from .mcp_tools import (ListCounts, OutcomeWatcher, Unreadable, decide, filter_list_events, filter_list_json,
                        log_fields)
from .tracing import RequestTrace, upstream_failed

PROTOCOL_VERSION = "2026-07-28"
METHODS = frozenset(get_args(McpMethod))
# The body field (in `params`) that Mcp-Name repeats, for the methods that have one.
_NAME_FIELD = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"

# Reasons in mcp.denied audit events.
ORIGIN = "origin"
UNKNOWN_SERVER = "unknown_server"
VERSION = "version"
HEADER_MISMATCH = "header_mismatch"
METHOD_DENIED = "method_denied"
TOOL_DENIED = "tool_denied"
BAD_REQUEST = "bad_request"

# JSON-RPC and MCP error codes.
_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_HEADER_MISMATCH = -32020
_UNSUPPORTED_VERSION = -32022
# The gateway's own. The spec wants new codes outside -32768..-32000, and no official SDK uses this one
# (docs/design.md, Decisions). An Origin's 403 has the same code, with `data`.
TOOL_NOT_PERMITTED = -31403

_TRACE_CONTEXT_KEYS = frozenset({"traceparent", "tracestate", "baggage"})
_PASS_BACK = ("content-type", "cache-control", "x-accel-buffering")
_B64_PREFIX, _B64_SUFFIX = "=?base64?", "?="
# A header value that needs no encoding: printable ASCII without a space at either end.
_PLAIN_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?")
_UPSTREAM_ERRORS = frozenset({"upstream_timeout", "upstream_unavailable", "upstream_error"})


# ---------------------------------------------------------------- header values

def decode_header_value(value: str) -> str | None:
    """The text a header value stands for: itself, or the content of `=?base64?...?=`. None if it is malformed:
    not printable ASCII, or not the one correct base64 form of a UTF-8 text."""
    if value.startswith(_B64_PREFIX) and value.endswith(_B64_SUFFIX):
        encoded = value[len(_B64_PREFIX):-len(_B64_SUFFIX)]
        try:
            raw = base64.b64decode(encoded, validate=True)
            # Python's decoder ignores stray bits and some extra padding; encoding again shows them up.
            return raw.decode() if raw and base64.b64encode(raw).decode() == encoded else None
        except (binascii.Error, ValueError):
            return None
    return value if _PLAIN_VALUE.fullmatch(value) else None


def encode_header_value(text: str) -> str:
    looks_encoded = text.startswith(_B64_PREFIX) and text.endswith(_B64_SUFFIX)
    if _PLAIN_VALUE.fullmatch(text) and not looks_encoded:
        return text
    return f"{_B64_PREFIX}{base64.b64encode(text.encode()).decode()}{_B64_SUFFIX}"


# ---------------------------------------------------------------- checks

def _check_origin(gw: Gateway, request: Request) -> None:
    origins = request.headers.getlist("origin")
    if origins and (len(origins) > 1 or origins[0] not in gw.cfg.mcp.allowed_origins):
        raise GatewayError(403, "origin_not_allowed", "This Origin may not call the MCP endpoint.", denial=ORIGIN)


def _field(obj: dict, key: str, rpc_id: str | int) -> object:
    """obj[key], refusing a second spelling that differs only in case: some JSON parsers (Go's encoding/json)
    match names case-insensitively, so the server could read a value that wasn't checked."""
    if any(k != key and k.casefold() == key.casefold() for k in obj):
        raise RpcError(400, "invalid_params", _INVALID_PARAMS, f"More than one spelling of {key!r}.",
                       denial=BAD_REQUEST, rpc_id=rpc_id)
    return obj.get(key)


def _parse_request(buf: bytearray) -> dict:
    """The body as one JSON-RPC request with a method, an id and an object (or nothing) as params."""
    try:
        body = json.loads(buf)
    except (ValueError, RecursionError):  # also bad UTF-8, too many digits, too deeply nested
        raise RpcError(400, "invalid_json", _PARSE_ERROR, "Request body is not valid JSON.",
                       denial=BAD_REQUEST) from None

    def invalid(message: str, rpc_id=None) -> RpcError:
        return RpcError(400, "invalid_request", _INVALID_REQUEST, message, denial=BAD_REQUEST, rpc_id=rpc_id)

    if not isinstance(body, dict):
        raise invalid("The body must be one JSON-RPC request; batches are not supported.")
    rpc_id = body.get("id")
    if isinstance(rpc_id, bool) or not isinstance(rpc_id, (str, int)):
        raise invalid("The body must be a JSON-RPC request with a string or integer id; "
                      "notifications and responses are not accepted.")
    if isinstance(rpc_id, str) and not _is_unicode(rpc_id):
        raise invalid("The id is not valid Unicode.")
    if set(body) - {"jsonrpc", "id", "method", "params"}:
        raise invalid("A JSON-RPC request has only jsonrpc, id, method and params.", rpc_id)
    if body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
        raise invalid("The body must be a JSON-RPC 2.0 request with a method.", rpc_id)
    if not isinstance(body.get("params", {}), dict):
        raise invalid("params must be an object.", rpc_id)
    return body


def _is_unicode(text: str) -> bool:
    try:
        text.encode()
        return True
    except UnicodeEncodeError:  # a lone surrogate, written as \ud800 in JSON
        return False


def _check_version_header(request: Request, rpc_id: str | int) -> None:
    sent = request.headers.getlist("mcp-protocol-version")
    if not sent:
        # What a client of an older revision gets for `initialize`, which has no version header.
        raise RpcError(400, "header_mismatch", _HEADER_MISMATCH,
                       f"Missing MCP-Protocol-Version header. This server supports only {PROTOCOL_VERSION}.",
                       denial=HEADER_MISMATCH, rpc_id=rpc_id, data={"supported": [PROTOCOL_VERSION]})
    if len(sent) > 1:
        raise _mismatch("MCP-Protocol-Version is sent more than once.", rpc_id)
    if sent[0] != PROTOCOL_VERSION:
        raise RpcError(400, "unsupported_protocol_version", _UNSUPPORTED_VERSION, "Unsupported protocol version",
                       denial=VERSION, rpc_id=rpc_id,
                       data={"supported": [PROTOCOL_VERSION], "requested": sent[0][:64]})


def _mismatch(message: str, rpc_id: str | int) -> RpcError:
    return RpcError(400, "header_mismatch", _HEADER_MISMATCH, f"Header mismatch: {message}",
                    denial=HEADER_MISMATCH, rpc_id=rpc_id)


def _check_headers(request: Request, body: dict) -> dict[str, str]:
    """The header-body check. Returns the MCP headers for the upstream, built from the body."""
    rpc_id, method, params = body["id"], body["method"], body.get("params", {})

    def one(name: str) -> str:
        values = request.headers.getlist(name)
        if len(values) != 1:
            raise _mismatch(f"{name} is {'sent more than once' if values else 'missing'}.", rpc_id)
        return values[0]

    def required(value: object, where: str) -> str:
        if not isinstance(value, str) or not value:
            raise RpcError(400, "invalid_params", _INVALID_PARAMS, f"{where} must be a non-empty string.",
                           denial=BAD_REQUEST, rpc_id=rpc_id)
        return value

    meta = _field(params, "_meta", rpc_id)
    version = required(_field(meta, _VERSION_KEY, rpc_id) if isinstance(meta, dict) else None,
                       f"params._meta[{_VERSION_KEY!r}]")
    if version != PROTOCOL_VERSION:  # the header is known to say PROTOCOL_VERSION
        raise _mismatch("MCP-Protocol-Version does not match the version in the body.", rpc_id)
    # Values are never quoted in the messages: a tool name is the caller's text.
    if one("Mcp-Method") != method:
        raise _mismatch("Mcp-Method does not match the method in the body.", rpc_id)
    headers = {"mcp-protocol-version": PROTOCOL_VERSION, "mcp-method": method}
    if field := _NAME_FIELD.get(method):
        name = required(_field(params, field, rpc_id), f"params.{field}")
        if decode_header_value(one("Mcp-Name")) != name:
            raise _mismatch(f"Mcp-Name does not match params.{field}.", rpc_id)
        headers["mcp-name"] = encode_header_value(name)
    return headers


def _serialize(body: dict) -> bytes:
    try:
        return json.dumps(body, allow_nan=False).encode()
    except (ValueError, RecursionError):  # NaN, Infinity or 1e999: not JSON, and parsers differ on them
        raise RpcError(400, "invalid_json", _PARSE_ERROR, "Request body is not valid JSON.",
                       denial=BAD_REQUEST, rpc_id=body["id"]) from None


# ---------------------------------------------------------------- handler

async def proxy_mcp(request: Request) -> Response:
    rid, client_id = _request_ids(request)
    fields: dict = {"request_id": rid, **client_id, "path": "/mcp/{server}"}  # the template: the caller chose the rest
    request.state.rpc_id = None  # until the body has been read
    gw: Gateway = request.app.state.gw
    trace = gw.tracing.request(request.headers)
    if trace.trace_id:
        fields["trace_id"] = trace.trace_id
    try:
        response = await _proxy(request, rid, fields, trace)
    except ClientDisconnect:
        # The client left while sending its request, so nothing was forwarded; or while the server was working on it.
        fields.update(status=_NO_RESPONSE, outcome=CLIENT_LEFT)
        _finish(gw, trace, fields, sent=True)
        response = Response(status_code=400)
    except Exception:
        errlog.exception("unhandled error (request_id=%s)", rid)
        fields.update(status=500, error="internal_error", outcome="error")
        e = _finish(gw, trace, fields) or GatewayError(500, "internal_error", "Internal gateway error.")
        response = e.rpc_response(rid, request.state.rpc_id)
    if trace.trace_id:
        response.headers["x-trace-id"] = trace.trace_id
    return response


async def _checked_body(gw: Gateway, tenant: Tenant, server: str, request: Request, fields: dict,
                        trace: RequestTrace) -> tuple[dict, dict[str, str]]:
    """The body to forward and its MCP headers, after every check on the request itself."""
    try:
        buf = await _read_body(request, gw.cfg)
    except GatewayError as e:  # 408, 413 or 415
        e.denial = BAD_REQUEST
        raise
    body = _parse_request(buf)
    request.state.rpc_id = body["id"]
    method = body["method"]
    if method in METHODS:
        fields["method"] = method
    _check_version_header(request, body["id"])
    headers = _check_headers(request, body)
    trace.link_client(body["params"]["_meta"].get("traceparent"))  # where MCP clients put it
    access = tenant.mcp[server]
    if method not in access.methods:
        # The same answer as for a method that doesn't exist.
        raise RpcError(404, "method_not_allowed", _METHOD_NOT_FOUND, "Method not found", denial=METHOD_DENIED,
                       rpc_id=body["id"])
    _serialize(body)  # refuses what can't be sent on, before the call is recorded as allowed
    if method == "tools/call":
        name = body["params"]["name"]
        allowed, rule = decide(access.tools, name)
        fields.update(log_fields(gw.cfg, server, name, allowed), tool_rule=rule)
        if not allowed:
            # Inside a 200, so that MCP clients hand it to the agent. The same for a tool that doesn't exist.
            raise RpcError(200, "tool_not_permitted", TOOL_NOT_PERMITTED, "Tool not permitted", denial=TOOL_DENIED,
                           rpc_id=body["id"])
        if not gw.audit.tool_allowed(fields) and gw.audit.fail_closed:
            raise audit_unavailable()
    return body, headers


def _set_trace_context(body: dict, trace_headers: dict[str, str]) -> None:
    """The gateway's trace context in place of the caller's, however that is spelled."""
    meta = body["params"]["_meta"]
    for key in [k for k in meta if k.casefold() in _TRACE_CONTEXT_KEYS]:
        del meta[key]
    meta.update(trace_headers)


async def _proxy(request: Request, rid: str, fields: dict, trace: RequestTrace) -> Response:
    gw: Gateway = request.app.state.gw
    server = request.path_params["server"]
    if server in gw.cfg.mcp.servers:  # a name the caller made up is not recorded
        fields["server"] = server
    t0 = time.perf_counter()
    rl_headers: dict[str, str] = {}

    def elapsed_ms() -> float:
        return round((time.perf_counter() - t0) * 1000, 1)

    try:
        _check_origin(gw, request)  # before anything else: it protects against web pages, whatever they send
        if request.method != "POST":
            raise GatewayError(405, "http_method_not_allowed", "The MCP endpoint accepts only POST.",
                               headers={"allow": "POST"}, denial=BAD_REQUEST)
        gw.audit.require()
        with trace.span("auth"):
            tenant = gw.keys.authenticate(request.headers.get("authorization"))
        fields["tenant"] = tenant.name
        with trace.span("ratelimit.requests"):
            rl_headers.update(await gw.limiter.check_requests(tenant.name))
        with trace.span("mcp.check"):
            # The same 404 for "doesn't exist" and "not yours", as for models.
            if server not in tenant.mcp:
                raise GatewayError(404, "mcp_server_not_found",
                                   "This MCP server does not exist or is not available to this key.",
                                   denial=UNKNOWN_SERVER)
            body, mcp_headers = await _checked_body(gw, tenant, server, request, fields, trace)
        up_span = trace.open("upstream", SpanKind.CLIENT)
        up_span.set_attribute("gateway.upstream", server)
        try:
            upstream = await unless_client_leaves(
                request, lambda: _send(gw, server, body, mcp_headers, request, rid, trace, up_span))
            whole = None
            if body["method"] == "tools/list" and not _is_stream(upstream):
                whole = await unless_client_leaves(
                    request, lambda: _filtered_list(gw, upstream, tenant.mcp[server].tools, fields))
        except ClientDisconnect:
            trace.close(up_span)
            fields.update(bytes_out=0, latency_ms=elapsed_ms(), **({"tool_outcome": "unknown"} if "tool" in fields else {}))
            raise
        except GatewayError as e:
            upstream_failed(up_span, e.code)
            trace.close(up_span)
            raise
    except GatewayError as e:
        audited = audit_refusal(gw, request, e, fields)
        fields.update(e.log_fields)
        fields.update(status=e.status, error=e.code, latency_ms=elapsed_ms(),
                      outcome="upstream_failed" if e.code in _UPSTREAM_ERRORS else "refused")
        e = _finish(gw, trace, fields, audited=audited) or e
        if e.status != 429:
            e.headers = {**rl_headers, **e.headers}
        return e.rpc_response(rid, request.state.rpc_id)
    if whole is None:
        return _relay(gw, trace, up_span, upstream, rid, fields, rl_headers, elapsed_ms, body,
                      tenant.mcp[server].tools)
    trace.close(up_span)
    fields.update(status=upstream.status_code, stream=False, outcome="relayed", bytes_out=len(whole),
                  latency_ms=elapsed_ms())
    if e := _finish(gw, trace, fields):
        return e.rpc_response(rid, body["id"])
    return Response(whole, upstream.status_code, {**rl_headers, **_LIST_HEADERS, "x-request-id": rid},
                    media_type="application/json")


def _is_stream(upstream: httpx.Response) -> bool:
    return upstream.headers.get("content-type", "").lower().startswith("text/event-stream")


# A filtered list is one tenant's: the upstream's own Cache-Control was written for the whole list.
_LIST_HEADERS = {"cache-control": "private, no-store"}


def _record_list(gw: Gateway, fields: dict, counts: ListCounts) -> None:
    fields.update(tools_shown=counts.shown, tools_hidden=counts.hidden)
    if not gw.audit.tools_listed(fields) and gw.audit.fail_closed:
        raise audit_unavailable()


def _unusable_list(upstream_status: int) -> GatewayError:
    return GatewayError(502, "upstream_error", "The MCP server returned an unusable tool list.",
                        log_fields={"upstream_status": upstream_status})


async def _filtered_list(gw: Gateway, upstream: httpx.Response, rules: ToolRules, fields: dict) -> bytes:
    """A JSON answer to tools/list, read whole and filtered before anything is sent."""
    try:
        body, counts = await filter_list_json(upstream.aiter_bytes(), rules)
    except Unreadable:
        raise _unusable_list(upstream.status_code) from None
    except httpx.TimeoutException:
        raise GatewayError(504, "upstream_timeout", "The MCP server timed out.") from None
    except httpx.HTTPError:
        raise GatewayError(502, "upstream_unavailable", "The MCP server is unavailable.") from None
    finally:
        with anyio.move_on_after(_CLOSE_TIMEOUT_S, shield=True), suppress(httpx.HTTPError):
            await upstream.aclose()
    if counts is not None:
        _record_list(gw, fields, counts)
    return body


async def _send(gw: Gateway, server: str, body: dict, mcp_headers: dict[str, str], request: Request, rid: str,
                trace: RequestTrace, up_span: Span) -> httpx.Response:
    """Forward the request; returns once the response headers are in. Raises GatewayError if the server can't be
    reached or its answer must not be passed on."""
    trace_headers = trace.headers_for(up_span)
    _set_trace_context(body, trace_headers)
    payload = _serialize(body)
    headers = {**mcp_headers, "content-type": "application/json", "accept-encoding": "identity",
               "x-request-id": rid, **trace_headers}
    # As sent, in bytes: Mcp-Param-* repeat tool arguments, and only the server knows which, so it checks them.
    passed = [(k, v) for k, v in request.headers.raw if k == b"accept" or k.startswith(b"mcp-param-")]
    client = gw.mcp_clients[server]
    upstream_req = client.build_request("POST", gw.cfg.mcp.servers[server].url, content=payload,
                                        headers=[*((k.encode(), v.encode()) for k, v in headers.items()), *passed])
    try:
        upstream = await client.send(upstream_req, stream=True)
    except httpx.TimeoutException:
        raise GatewayError(504, "upstream_timeout", "The MCP server timed out.") from None
    except httpx.TransportError:
        raise GatewayError(502, "upstream_unavailable", "The MCP server is unavailable.") from None
    status = upstream.status_code
    up_span.set_attribute("http.response.status_code", status)
    ctype = upstream.headers.get("content-type", "").split(";")[0].strip().lower()
    expected = ("application/json", "text/event-stream") if status == 200 else ("application/json",)
    if not (status == 200 or 400 <= status < 500) or status in _HIDE_UPSTREAM_STATUS or ctype not in expected:
        await upstream.aclose()
        raise GatewayError(502, "upstream_error", "The MCP server returned an error.",
                           log_fields={"upstream_status": status})
    if status >= 400:
        upstream_failed(up_span, str(status))
    return upstream


def _relay(gw: Gateway, trace: RequestTrace, up_span: Span, upstream: httpx.Response, rid: str, fields: dict,
           rl_headers: dict[str, str], elapsed_ms, body: dict, rules: ToolRules) -> Response:
    """Pass the response on as it arrives: byte for byte, except that a streamed tools/list is filtered event by
    event. For SSE a client that leaves cancels the request (MCP's rule), which closing the upstream tells the
    server."""
    status = upstream.status_code
    stream = _is_stream(upstream)
    watcher = OutcomeWatcher(stream) if body["method"] == "tools/call" else None
    listing = body["method"] == "tools/list"
    fields.update(status=status, stream=stream, upstream_ttfb_ms=elapsed_ms(), outcome="relayed")
    headers = {k: v for k in _PASS_BACK if (v := upstream.headers.get(k))}
    if listing:
        headers.update(_LIST_HEADERS)
    headers.update(rl_headers)
    headers["x-request-id"] = rid
    sent = 0
    relayed = finishing = unsent = False

    def client_left(started: bool) -> None:
        nonlocal unsent
        if relayed:  # http.disconnect also arrives after a complete response
            return
        fields["outcome"] = CLIENT_LEFT
        if not started:
            unsent = True
            fields.update(status=_NO_RESPONSE, upstream_status=status)

    async def finish() -> None:
        """Runs once, shielded from cancellation, however the response ends (see _RelayedResponse)."""
        nonlocal finishing
        if finishing:
            return
        finishing = True
        with anyio.CancelScope(shield=True):
            trace.close(up_span)
            fields.update(bytes_out=0 if unsent else sent, latency_ms=elapsed_ms())
            if watcher is not None:
                fields["tool_outcome"] = watcher.result()
            _finish(gw, trace, fields, sent=True)
            with anyio.move_on_after(_CLOSE_TIMEOUT_S), suppress(httpx.HTTPError):
                await upstream.aclose()

    async def filtered() -> AsyncIterator[bytes]:
        """The 200 is already sent, so a list that can't be passed on ends the stream with a JSON-RPC error."""
        try:
            async for event in filter_list_events(upstream.aiter_bytes(), rules,
                                                  lambda counts: _record_list(gw, fields, counts)):
                yield event
            return
        except Unreadable:
            failure = _unusable_list(status)
            fields.update(error=failure.code, outcome="upstream_failed")
            upstream_failed(up_span, failure.code)
        except GatewayError as e:  # the audit log can't be written
            failure = e
            fields.update(error=e.code, outcome="error")
        error = {"jsonrpc": "2.0", "id": body["id"], "error": failure.rpc_error(rid)}
        yield b"event: message\ndata: " + json.dumps(error).encode() + b"\n\n"

    async def relay() -> AsyncIterator[bytes]:
        nonlocal sent, relayed
        try:
            async for chunk in filtered() if listing else upstream.aiter_bytes():
                if watcher is not None:
                    watcher.feed(chunk)
                sent += len(chunk)
                yield chunk
            relayed = True
        except httpx.HTTPError as e:
            # The status is already sent; record the failure and end the stream.
            fields.update(error=f"upstream_stream_{type(e).__name__}", outcome="upstream_failed")
            upstream_failed(up_span, type(e).__name__)
        finally:
            await finish()

    return _RelayedResponse(relay(), finish, client_left, status_code=status, headers=headers)
