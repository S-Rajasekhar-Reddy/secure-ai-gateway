"""Request traces (phase 6): OpenTelemetry spans sent to a Collector over OTLP/HTTP.

One trace per completion request:

    gateway.request (server)
      auth, ratelimit.requests, inspection.input, ratelimit.tokens
      upstream (client; its `traceparent` goes to the model server, so vLLM's span becomes its child)
      settle

Rules (docs/design.md, phase 6):
  - A caller's `traceparent` is never the parent, only a link: callers can't add gateway spans to another
    trace or force sampling.
  - Tracing never blocks or fails a request. Export runs on a background thread; if the Collector is
    down, spans are dropped.
  - Spans carry ids, names from the gateway's own config, counts and timings. Never prompts, completions,
    matched values, keys or exception messages.

The tracer provider belongs to the gateway and is never installed as the process-wide one: FastAPI's
built-in telemetry would pick that up and use the caller's `traceparent` as its parent.

Parents are passed explicitly instead of through OpenTelemetry's "current span", because a streamed
response runs after the handler has returned, in a different context.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

import anyio
from opentelemetry import trace as ot
from opentelemetry.context import Context
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from . import __version__
from .config import TracingSettings
from .errors import GatewayError

log = logging.getLogger("gateway.tracing")

# Per export attempt, retries included. The SDK's default (10 s) only makes shutdown slower.
_EXPORT_TIMEOUT_S = 2.0
# Longest the gateway waits at shutdown for the last spans. The SDK alone would wait up to 30 s, which is
# also Kubernetes' default grace period.
_SHUTDOWN_TIMEOUT_S = 3.0

_W3C = TraceContextTextMapPropagator()
_MAX_TRACEPARENT = 256  # today's version is 55 characters

# Access-log field -> attribute on gateway.request. Only fields listed here reach the span.
_REQUEST_ATTRIBUTES = {
    "request_id": "gateway.request_id",
    "client_request_id": "gateway.client_request_id",  # a UUID or a ULID; anything else only as the next two
    "caller_request_id_sha256": "gateway.caller_request_id_sha256",
    "caller_request_id_length": "gateway.caller_request_id_length",
    "path": "http.route",
    "tenant": "gateway.tenant",
    "model": "gen_ai.request.model",
    "server": "gateway.mcp.server",
    "method": "mcp.method.name",
    "stream": "gateway.stream",
    "status": "http.response.status_code",
    "error": "error.type",
    "outcome": "gateway.outcome",
    "tokens_reserved": "gateway.tokens.reserved",
    "tokens_charged": "gateway.tokens.charged",
}


def _mark_failed(span: ot.Span, error_type: str, server_side: bool) -> None:
    """Refusals (4xx) record why but aren't span errors; failures on our side or upstream are."""
    span.set_attribute("error.type", error_type)
    if server_side:
        span.set_status(ot.StatusCode.ERROR)


class RequestTrace:
    """The spans of one request. With tracing off, every span is a no-op and `trace_id` is None."""

    def __init__(self, tracer: ot.Tracer, headers: Mapping[str, str]) -> None:
        self._tracer = tracer
        self._open: list[ot.Span] = []
        self._ended = False
        self._linked: set[tuple[int, int]] = set()
        self.root = tracer.start_span("gateway.request", context=Context(), kind=ot.SpanKind.SERVER)
        self.link_client(headers.get("traceparent"))
        self._parent = ot.set_span_in_context(self.root, Context())
        ctx = self.root.get_span_context()
        # Set only if the trace is recorded, so an id in a response or log line can be looked up.
        self.trace_id = f"{ctx.trace_id:032x}" if ctx.is_valid and ctx.trace_flags.sampled else None

    def link_client(self, traceparent: object) -> None:
        """Link the span a caller's `traceparent` names. Ignored unless valid; the same span is linked once.
        Only `traceparent` is read: `tracestate` and `baggage` are free text chosen by the caller."""
        if not isinstance(traceparent, str) or len(traceparent) > _MAX_TRACEPARENT:
            return
        caller = ot.get_current_span(
            _W3C.extract({"traceparent": traceparent}, context=Context())).get_span_context()
        if caller.is_valid and (key := (caller.trace_id, caller.span_id)) not in self._linked:
            self._linked.add(key)
            self.root.add_link(caller, {"gateway.link": "client"})

    def open(self, name: str, kind: ot.SpanKind = ot.SpanKind.INTERNAL) -> ot.Span:
        """Start a child of gateway.request that outlives the current block. Finish it with close()."""
        span = self._tracer.start_span(name, context=self._parent, kind=kind)
        self._open.append(span)
        return span

    def close(self, span: ot.Span) -> None:
        if span in self._open:
            self._open.remove(span)
            span.end()

    @contextmanager
    def span(self, name: str) -> Iterator[ot.Span]:
        span = self.open(name)
        try:
            yield span
        except GatewayError as e:
            _mark_failed(span, e.code, e.status >= 500)
            raise
        except Exception as e:
            _mark_failed(span, type(e).__name__, True)  # the type only: messages can quote content
            raise
        finally:
            self.close(span)

    @staticmethod
    def headers_for(span: ot.Span) -> dict[str, str]:
        """`traceparent` naming `span` as the parent. Sent even when the trace isn't sampled, so the
        model server follows that decision instead of starting a trace of its own. Empty if tracing is off."""
        headers: dict[str, str] = {}
        _W3C.inject(headers, context=ot.set_span_in_context(span, Context()))
        return headers

    def end(self, fields: Mapping[str, object]) -> None:
        """End gateway.request, and any child still open, with attributes from the access-log fields."""
        if self._ended:
            return
        self._ended = True
        for span in reversed(self._open):  # only after an unexpected error: normal paths close their own
            _mark_failed(span, str(fields.get("error", "unfinished")), True)
            span.end()
        self._open.clear()
        for field, attribute in _REQUEST_ATTRIBUTES.items():
            if (value := fields.get(field)) is not None:
                self.root.set_attribute(attribute, value)
        status = fields.get("status")
        # A stream that broke after a 200 was sent has an error but keeps its status; so does a failure whose
        # client had already left (499). A denied MCP tool call is a refusal inside a 200.
        broken = status in (200, 499) and "error" in fields and fields.get("outcome") != "refused"
        if (isinstance(status, int) and status >= 500) or broken:
            self.root.set_status(ot.StatusCode.ERROR)
        self.root.end()


def upstream_failed(span: ot.Span, error_type: str) -> None:
    _mark_failed(span, error_type, True)


def add_finding_events(span: ot.Span, fields: Mapping) -> None:
    """Span events for what inspection found: finding types, counts and actions, never the values.
    `fields` are the access-log fields from InputReport or OutputReport."""
    for direction in ("input", "output"):
        if findings := fields.get(f"{direction}_findings"):
            attributes = {f"inspection.count.{t}": n for t, n in findings.items()}
            attributes |= {f"inspection.action.{c}": a for c, a in fields[f"{direction}_actions"].items()
                           if c != "injection"}
            if fields.get(f"{direction}_blocked"):
                attributes["inspection.blocked"] = True
            span.add_event(f"inspection.{direction}.findings", attributes)
    if rules := fields.get("injection_rules"):
        span.add_event("injection.scored", {
            "injection.score": fields["injection_score"], "injection.rules_fired": len(rules),
            # Below the threshold a score is recorded but nothing is done about it.
            "injection.action": fields.get("input_actions", {}).get("injection", "none")})


async def shutdown_in_background(provider, what: str) -> None:
    """Flush and stop an OpenTelemetry provider, waiting at most _SHUTDOWN_TIMEOUT_S."""
    # A daemon thread, so a stuck export can't keep the process alive either.
    worker = threading.Thread(target=provider.shutdown, name="telemetry-shutdown", daemon=True)
    worker.start()
    deadline = time.monotonic() + _SHUTDOWN_TIMEOUT_S
    while worker.is_alive() and time.monotonic() < deadline:
        await anyio.sleep(0.02)
    if worker.is_alive():
        log.warning("telemetry: %s not delivered within %.0f s; dropped", what, _SHUTDOWN_TIMEOUT_S)


class Tracing:
    """Owns the tracer provider. `exporter` is for tests: spans go to it synchronously."""

    def __init__(self, settings: TracingSettings, exporter=None) -> None:
        self._settings = settings
        self._exporter = exporter
        self._provider = None
        self._tracer: ot.Tracer = ot.NoOpTracer()

    def start(self) -> None:
        s = self._settings
        if self._exporter is None and s.otlp_endpoint is None:
            return
        # Imported here so a gateway without tracing doesn't load the SDK.
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
        if self._exporter is not None:
            processor = SimpleSpanProcessor(self._exporter)
        else:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            processor = BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{s.otlp_endpoint}/v1/traces",
                                                            timeout=_EXPORT_TIMEOUT_S))
        self._provider = TracerProvider(
            sampler=ParentBased(TraceIdRatioBased(s.sample_ratio)),
            resource=Resource.create({"service.name": s.service_name, "service.version": __version__}),
            shutdown_on_exit=False)  # stop() does it, with a time limit
        self._provider.add_span_processor(processor)
        self._tracer = self._provider.get_tracer("gateway", __version__)

    async def stop(self) -> None:
        if self._provider is not None:
            await shutdown_in_background(self._provider, "last spans")

    def request(self, headers: Mapping[str, str]) -> RequestTrace:
        return RequestTrace(self._tracer, headers)
