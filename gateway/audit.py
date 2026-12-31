"""The audit log (phase 6): an append-only, hash-chained record of what the gateway decided.

One JSON line per event. Every line carries `prev`, the hash of the line before it, and `hash`, the SHA-256
of its own canonical JSON without `hash`, so editing, deleting or reordering a line breaks the chain from
there on. scripts/verify_audit.py checks it.

Each start of the gateway opens a new file with a new chain: one file is one chain, replicas never share
one, and a line cut short by a crash is never continued.

The chain alone can't show that its end was cut off, or that the whole file was rewritten. Checkpoints
(chain id, seq, hash) therefore go to a second place through the OpenTelemetry Collector, which writes them
to a volume the gateway can't reach. They are sent in the background: if the Collector is down they are
lost, and requests are unaffected.

Rules (docs/design.md, phase 6):
  - Events hold ids, names from the gateway's own config (and MCP's own method names), codes, counts and
    timings. Never prompts, completions, matched values, keys or a name the caller made up. A called MCP tool is
    named only if a configured rule matches it (mcp_tools.log_fields).
  - A refusal is written before it is returned. If it can't be, the caller gets a 503 instead
    (on_write_error: closed) and the number of lost events is recorded once writing works again.
  - Except for refusals that come in floods: a caller without a tenant (no or a bad key, a bad Origin) and a tenant
    over its rate limit. The first one per client address or tenant and minute is written like any other, the rest are
    counted, and one refusals.repeated event at the end of the minute has the count.
  - Model lists have no rate limit, so they are counted per tenant in the same way: requests.repeated.
  - A client's address appears only as a keyed hash (client_ref.py): this log can't be edited, so nothing personal goes in.

Writes are plain blocking appends from the event loop, without fsync: they survive a crash of the gateway,
but the last ones can be lost if the machine itself goes down.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import socket
import time
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .client_ref import client_ref, group
from .config import AuditSettings, GatewayConfig
from .errors import GatewayError
from .tracing import shutdown_in_background

log = logging.getLogger("gateway.error")
copylog = logging.getLogger("gateway.audit")

SCHEMA_VERSION = 1
NO_PREVIOUS = "0" * 64  # `prev` of a chain's first line
MODELS_PATH = "/v1/models"
CLIENT_LEFT = "client_disconnected"  # `outcome` when the client left before its response had been relayed
_EXPORT_TIMEOUT_S = 2.0
_CHECKPOINT_DELAY_MS = 1000
_REPEAT_WINDOW_S = 60.0
_MAX_ADDRESSES = 64          # told apart per window; all others share one count, so a botnet can't fill the log either
_OTHERS = "others"
_MIN_ADDRESS_KEY = 16        # characters

# Refusals that are security decisions: error code -> event. Other refusals (bad JSON, max_tokens too
# large, ...) are only in request.completed.
_REFUSALS = {
    "missing_api_key": "auth.denied",
    "invalid_auth_scheme": "auth.denied",
    "invalid_api_key": "auth.denied",
    "model_not_found": "model.denied",
    "body_read_timeout": "request.denied",
    "requests_rate_limit_exceeded": "ratelimit.denied",
    "tokens_rate_limit_exceeded": "ratelimit.denied",
    "request_exceeds_token_limit": "ratelimit.denied",
    "rate_limiter_unavailable": "ratelimit.denied",
    "upstream_timeout": "upstream.failed",
    "upstream_unavailable": "upstream.failed",
    "upstream_error": "upstream.failed",
}
# Which request the event belongs to.
_CONTEXT = ("request_id", "trace_id", "tenant", "client_ref", "model", "server", "method",
            "tool", "tool_ref", "tool_sha256_prefix", "tool_length", "tool_rule")


# Access-log fields that must not get into the audit log.
_ACCESS_LOG_ONLY = ("client_address",)


def canonical(obj: Mapping) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def config_sha256(cfg: GatewayConfig) -> str:
    """Identifies the running config, defaults included. The config holds key hashes, never keys."""
    return hashlib.sha256(canonical(cfg.model_dump(mode="json"))).hexdigest()


def unavailable() -> GatewayError:
    return GatewayError(503, "audit_unavailable", "The audit log can't be written; retry shortly.")


def _strongest(actions) -> str:
    return next(a for a in ("block", "redact", "flag") if a in actions)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class _Repeats:
    """Refusals of one client address or tenant, or model lists of one tenant, after the first in this window."""
    who: dict[str, str]
    lists: bool = False  # model lists: allowed, so without error codes
    since: str = field(default_factory=_now)
    reasons: Counter = field(default_factory=Counter)
    paths: Counter = field(default_factory=Counter)

    @property
    def event(self) -> str:
        return "requests.repeated" if self.lists else "refusals.repeated"

    def summary(self) -> dict:
        decided = {"decision": "allow", "reason": "repeated_model_lists"} if self.lists else \
            {"decision": "deny", "reason": "repeated_refusals", "reasons": dict(self.reasons)}
        return {**self.who, **decided, "since": self.since, "count": self.paths.total(), "paths": dict(self.paths)}


class AuditLog:
    """`checkpoint_exporter` is for tests: checkpoints go to it synchronously."""

    def __init__(self, settings: AuditSettings, config_hash: str, checkpoint_exporter=None) -> None:
        self._settings = settings
        self._config_hash = config_hash
        self._exporter = checkpoint_exporter
        self.enabled = settings.directory is not None
        self.fail_closed = settings.on_write_error == "closed"
        self.path: str | None = None
        self.chain: str | None = None
        self._instance = socket.gethostname()
        self._fd: int | None = None
        self._size = 0            # bytes of complete lines written
        self._seq = 0             # of the next line
        self._prev = NO_PREVIOUS
        self._lost = 0            # events that couldn't be written since the last good write
        self._stopped = False
        self._provider = None
        self._logger = None
        self._checkpointed = -1   # seq of the last checkpoint
        self._address_key: bytes | None = None
        self._repeats: dict[tuple[str, str], _Repeats] = {}
        self._window: asyncio.TimerHandle | None = None  # its end

    # ---------------------------------------------------------------- lifecycle

    def start(self) -> None:
        if not self.enabled:
            return
        self._address_key = self._read_address_key()
        self._start_checkpoints()
        try:
            self._open()
        except OSError as e:
            if self.fail_closed:
                raise RuntimeError(f"audit log: can't write to {self._settings.directory}: {e.strerror}") from e
            log.error("audit log: can't write to %s (%s); continuing without it (on_write_error=open)",
                      self._settings.directory, e.strerror)

    def _read_address_key(self) -> bytes | None:
        name = self._settings.address_key_env
        key = os.environ.get(name, "")
        if not key:
            log.warning("audit log: env var %s is not set; refusals are recorded without a hash of the client's address", name)
            return None
        if len(key) < _MIN_ADDRESS_KEY:
            raise RuntimeError(f"audit log: env var {name} must have at least {_MIN_ADDRESS_KEY} characters")
        return key.encode()

    async def stop(self) -> None:
        if self._window is not None:
            self._window.cancel()
            self._window = None
        self._write_repeats()  # before the last checkpoint, which then covers them
        if left := sum(r.paths.total() for r in self._repeats.values()):
            log.error("audit log: stopping; %d repeated refusal(s) or model list(s) were never recorded", left)
        self._stopped = True
        if self._fd is not None:
            self._checkpoint()
            os.close(self._fd)
            self._fd = None
        if self._provider is not None:
            await shutdown_in_background(self._provider, "audit checkpoints")

    def _open(self) -> None:
        chain = uuid.uuid4().hex
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        instance = re.sub(r"[^A-Za-z0-9.-]", "_", self._instance)
        path = os.path.join(self._settings.directory, f"audit-{stamp}-{instance}-{chain[:8]}.jsonl")
        self._fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_APPEND, 0o600)
        self.path, self.chain = path, chain
        self._size, self._seq, self._prev, self._checkpointed = 0, 0, NO_PREVIOUS, -1
        try:
            self._append("chain.start", {"chain": chain, "version": __version__,
                                         "config_sha256": self._config_hash})
        except OSError:
            # Leave no empty file behind; the next attempt starts a new one.
            os.close(self._fd)
            self._fd = None
            os.unlink(path)
            raise

    # ---------------------------------------------------------------- writing

    def _append(self, event: str, fields: Mapping) -> None:
        record = {k: v for k, v in fields.items() if v is not None}
        record.update(v=SCHEMA_VERSION, seq=self._seq, instance=self._instance, event=event, prev=self._prev, ts=_now())
        digest = hashlib.sha256(canonical(record)).hexdigest()
        line = canonical({**record, "hash": digest}) + b"\n"
        try:
            if os.write(self._fd, line) != len(line):
                raise OSError(28, "short write (disk full?)")
        except OSError:
            # Cut a half-written line back, so the chain can go on from the last complete one.
            if os.fstat(self._fd).st_size > self._size:
                os.ftruncate(self._fd, self._size)
            raise
        self._size += len(line)
        self._prev = digest
        self._seq += 1
        if self._settings.copy_to_log:
            copylog.info(line[:-1].decode())
        if (self._seq - 1) % self._settings.checkpoint_every == 0:  # chain.start is seq 0: always one there
            self._checkpoint()

    def _recover(self) -> None:
        """After failed writes: reopen if needed and record how many events are missing."""
        if self._fd is None:
            self._open()
        if self._lost:
            self._append("audit.recovered", {"events_lost": self._lost})
            log.warning("audit log: writing again; %d event(s) were lost", self._lost)
            self._lost = 0

    def record(self, event: str, fields: Mapping) -> bool:
        """Append one event. False if it couldn't be written; the caller decides what that means."""
        if not self.enabled:
            return True
        try:
            if self._stopped:
                raise OSError(9, "the gateway is shutting down")
            self._recover()
            self._append(event, fields)
            return True
        except OSError as e:
            if not self._lost:  # once per outage, not once per request
                log.error("audit log: write failed (%s); on_write_error=%s", e.strerror,
                          self._settings.on_write_error)
            self._lost += 1
            return False

    def require(self) -> None:
        """Refuse new work (503) while the log is known to be failing, before a model is called."""
        if not self.enabled or not self.fail_closed or not self._lost:
            return
        try:
            self._recover()
        except OSError:
            raise unavailable() from None

    # ---------------------------------------------------------------- repeated refusals and model lists

    def _repeats_key(self, e: GatewayError, fields: Mapping, address: str | None) -> tuple[str, str] | None:
        """Whose refusals this one is counted with; None if it is always written, or never (no decision, e.g. bad JSON)."""
        if e.denial is None and e.code not in _REFUSALS:
            return None
        if "tenant" not in fields:
            key = ("client", group(address or ""))
            tracked = sum(kind == "client" for kind, _ in self._repeats)
            return key if key in self._repeats or tracked < _MAX_ADDRESSES else (_OTHERS, "")
        # A 429 for tokens can come after the request's text was inspected. What was found then stays in the log in full.
        return ("tenant", fields["tenant"]) if e.status == 429 and not fields.get("input_actions") else None

    def only_counted(self, e: GatewayError, fields: Mapping, address: str | None) -> bool:
        """True if this refusal repeats one that is already in the log for this window. It is counted, and gets no events."""
        if not self.enabled or self._stopped:
            return False
        repeats = self._repeats.get(self._repeats_key(e, fields, address))
        if repeats is None:
            return False
        repeats.reasons[e.code] += 1
        repeats.paths[fields["path"]] += 1
        return True

    @staticmethod
    def _lists_key(fields: Mapping) -> tuple[str, str] | None:
        """Whose model lists this request is counted with, if it is an answered one."""
        listed = fields["path"] == MODELS_PATH and "tenant" in fields and "error" not in fields
        return ("models", fields["tenant"]) if listed else None

    def list_only_counted(self, fields: Mapping) -> bool:
        """True if this model list repeats one that is already in the log for this window. It is counted, and gets no event.
        Never while events are being lost: unlike a refusal, an answer must not go out then (on_write_error: closed)."""
        repeats = self._repeats.get(self._lists_key(fields))
        if repeats is None or self._stopped or self._lost:
            return False
        repeats.paths[fields["path"]] += 1
        return True

    def _count_repeats(self, key: tuple[str, str], fields: Mapping) -> None:
        kind, name = key
        who = {"tenant": name} if kind in ("tenant", "models") else {"client_ref": _OTHERS} if kind == _OTHERS else \
            {k: fields[k] for k in ("client_ref",) if k in fields}
        self._repeats[key] = _Repeats(who, lists=kind == "models")
        self._start_window()

    def _start_window(self) -> None:
        if self._window is None:
            self._window = asyncio.get_running_loop().call_later(_REPEAT_WINDOW_S, self._end_window)

    def _end_window(self) -> None:
        self._window = None
        self._write_repeats()
        if self._repeats:
            self._start_window()

    def _write_repeats(self) -> None:
        """One event per address or tenant that was counted at all. Counts that can't be written are kept."""
        self._repeats = {k: r for k, r in self._repeats.items() if r.paths}
        for key, repeats in list(self._repeats.items()):
            try:
                self._recover()
                self._append(repeats.event, repeats.summary())
            except OSError as e:
                log.error("audit log: repeated refusals or model lists couldn't be written (%s); their counts are kept", e.strerror)
                return
            del self._repeats[key]

    # ---------------------------------------------------------------- events

    def refused(self, e: GatewayError, fields: Mapping, address: str | None = None) -> bool:
        """A GatewayError that is a security decision, or an upstream failure. `address`: the client's."""
        if "tenant" not in fields and address and self._address_key:
            fields = {**fields, "client_ref": client_ref(self._address_key, address)}
        written = self._refused(e, fields)
        if written and self.enabled and (key := self._repeats_key(e, fields, address)) and key not in self._repeats:
            self._count_repeats(key, fields)
        return written

    def _refused(self, e: GatewayError, fields: Mapping) -> bool:
        if e.code in ("content_blocked", "prompt_injection_suspected"):
            return self.inspected("input", {**fields, **e.log_fields})
        if e.denial is not None:
            return self.record("mcp.denied", {**_context(fields), "decision": "deny", "reason": e.denial,
                                              "error": e.code})
        event = _REFUSALS.get(e.code)
        if event is None:
            return True
        return self.record(event, {**_context(fields), "decision": "error" if event == "upstream.failed" else "deny",
                                   "reason": e.code, "upstream_status": e.log_fields.get("upstream_status")})

    def inspected(self, direction: str, fields: Mapping) -> bool:
        """What inspection found and did (block, redact or flag). `fields` are the access-log fields."""
        written = True
        actions = {c: a for c, a in fields.get(f"{direction}_actions", {}).items() if c != "injection"}
        if findings := fields.get(f"{direction}_findings"):
            decision = "block" if fields.get(f"{direction}_blocked") else _strongest(actions.values())
            written = self.record(f"inspection.{direction}", {
                **_context(fields), "decision": decision, "reason": "secrets_or_pii_found",
                "findings": findings, "actions": actions})
        if direction == "input" and (action := fields.get("input_actions", {}).get("injection")):
            written = self.record("injection.input", {
                **_context(fields), "decision": action, "reason": "injection_score_over_threshold",
                "injection_score": fields["injection_score"], "injection_rules": fields["injection_rules"]}) and written
        return written

    def tool_allowed(self, fields: Mapping) -> bool:
        """An MCP tool call that is about to be forwarded."""
        return self.record("mcp.tool.allowed", {**_context(fields), "decision": "allow"})

    def tools_listed(self, fields: Mapping) -> bool:
        """A tool list cut down to what the tenant may use: hidden tools are counted, not named."""
        return self.record("mcp.tools.listed", {**_context(fields), "decision": "allow",
                                                "tools_shown": fields["tools_shown"],
                                                "tools_hidden": fields["tools_hidden"]})

    def completed(self, fields: Mapping) -> bool:
        """The end of a request: the same facts as its access-log line."""
        error = fields.get("error")
        outcome = fields.get("outcome")
        if error is None:
            decision = "allow"
        else:  # a stream that broke keeps its status 200
            # 499 (the client left) isn't a refusal either.
            status = fields.get("status", 500)
            # A denied MCP tool call is a refusal inside a 200.
            refused = 400 <= status < 500 and status != 499 or status == 200 and outcome == "refused"
            decision = "deny" if refused else "error"
        facts = {k: v for k, v in fields.items() if k not in _ACCESS_LOG_ONLY}
        written = self.record("request.completed", {**facts, "decision": decision,
                                                    "reason": error or (outcome if outcome == CLIENT_LEFT else None)})
        if written and self.enabled and (key := self._lists_key(fields)) and key not in self._repeats:
            self._count_repeats(key, fields)  # the first model list of this window
        return written

    # ---------------------------------------------------------------- checkpoints

    def _start_checkpoints(self) -> None:
        endpoint = self._settings.checkpoint_otlp_endpoint
        if self._exporter is None and endpoint is None:
            return
        from opentelemetry.sdk.logs import LoggerProvider
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, SimpleLogRecordProcessor
        from opentelemetry.sdk.resources import Resource
        if self._exporter is not None:
            processor = SimpleLogRecordProcessor(self._exporter)
        else:
            from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
            processor = BatchLogRecordProcessor(
                OTLPLogExporter(endpoint=f"{endpoint}/v1/logs", timeout=_EXPORT_TIMEOUT_S),
                schedule_delay_millis=_CHECKPOINT_DELAY_MS)
        # Private to the audit log, like the tracer provider; stop() shuts it down with a time limit.
        self._provider = LoggerProvider(
            resource=Resource.create({"service.name": "secure-ai-gateway", "service.version": __version__}),
            shutdown_on_exit=False)
        self._provider.add_log_record_processor(processor)
        self._logger = self._provider.get_logger("gateway.audit", __version__)

    def _checkpoint(self) -> None:
        seq = self._seq - 1
        if self._logger is None or seq == self._checkpointed:
            return
        from opentelemetry.logs import LogRecord, SeverityNumber
        self._checkpointed = seq
        self._logger.emit(LogRecord(
            timestamp=time.time_ns(), severity_number=SeverityNumber.INFO, body="chain.checkpoint",
            attributes={"audit.chain": self.chain, "audit.seq": seq, "audit.hash": self._prev,
                        "audit.instance": self._instance}))


def _context(fields: Mapping) -> dict:
    return {k: fields[k] for k in _CONTEXT if k in fields}
