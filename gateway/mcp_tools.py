"""MCP tool rules: which tools a tenant may see and call (docs/design.md, phase 6).

  - decide(): allow and deny lists per tenant per server. Deny wins; a tool no rule names is denied.
  - filter_list_json(), filter_list_events(): `tools/list` answers cut down to the allowed tools. What reaches the
    client is rebuilt from what was parsed, so nothing the gateway couldn't read gets past it. If an answer
    can't be read, it is refused, not passed on.
  - OutcomeWatcher: whether a tool call failed, read from a copy of the answer. It only observes: the answer itself
    is passed on unchanged, and one that is too large or unreadable is "unknown".
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass

from .config import GatewayConfig, ToolRules

# What the official SDKs accept as a tool name. Any other name is denied, whatever the rules say.
_TOOL_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
INVALID_NAME = "invalid_name"
DEFAULT_DENY = "default"

# Largest tools/list answer (JSON) or single event (SSE) the gateway reads to filter it.
MAX_LIST_BYTES = 4 * 1024 * 1024
# Largest tools/call answer (JSON) or single event (SSE) read to see whether the call failed.
MAX_WATCHED_BYTES = 1024 * 1024


class Unreadable(Exception):
    """An upstream answer that can't be filtered."""


# ---------------------------------------------------------------- rules

def _matches(pattern: str, name: str) -> bool:
    return name.startswith(pattern[:-1]) if pattern.endswith("*") else name == pattern


def decide(rules: ToolRules, name: str) -> tuple[bool, str]:
    """(allowed?, the rule that decided)."""
    if not _TOOL_NAME.fullmatch(name):
        return False, INVALID_NAME
    for kind, patterns in (("deny", rules.deny), ("allow", rules.allow)):
        for pattern in patterns:
            if _matches(pattern, name):
                return kind == "allow", f"{kind}:{pattern}"
    return False, DEFAULT_DENY


def log_fields(cfg: GatewayConfig, server: str, name: str, allowed: bool) -> dict:
    """How a called tool appears in the audit and access logs. An allowed one by its name. A denied name is the
    caller's own text, so it is written out only if it matches a rule configured for this server, any tenant's; a
    bare `*` doesn't count, because it matches everything. Otherwise a short hash and the length still tell
    repeated calls apart and can be compared with a suspected name."""
    if not _TOOL_NAME.fullmatch(name):
        return {"tool_ref": INVALID_NAME}
    configured = (p for t in cfg.tenants if server in t.mcp
                  for p in (*t.mcp[server].tools.allow, *t.mcp[server].tools.deny))
    if allowed or any(p != "*" and _matches(p, name) for p in configured):
        return {"tool": name}
    return {"tool_ref": "unlisted", "tool_sha256_prefix": hashlib.sha256(name.encode()).hexdigest()[:12],
            "tool_length": len(name)}


# ---------------------------------------------------------------- tools/list

@dataclass
class ListCounts:
    shown: int = 0
    hidden: int = 0


_MESSAGE_KEYS = frozenset({"jsonrpc", "id", "method", "params", "result", "error"})


def _filter_message(data: bytes | str, rules: ToolRules) -> tuple[bytes, ListCounts | None]:
    """One JSON-RPC message, rebuilt with only the allowed tools. No counts if it isn't a result."""
    try:
        message = json.loads(data)
        if not isinstance(message, dict) or set(message) - _MESSAGE_KEYS:
            raise Unreadable
        counts = None
        if "result" in message:
            result = message["result"]
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                raise Unreadable
            shown = [t for t in result["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str)
                     and decide(rules, t["name"])[0]]
            counts = ListCounts(len(shown), len(result["tools"]) - len(shown))
            # `public` would let a shared cache give one tenant's list to another.
            message["result"] = {**result, "tools": shown, "cacheScope": "private"}
        return json.dumps(message, allow_nan=False).encode(), counts
    except (ValueError, RecursionError):  # not JSON, or a value that isn't (NaN)
        raise Unreadable from None


async def filter_list_json(chunks: AsyncIterator[bytes], rules: ToolRules) -> tuple[bytes, ListCounts | None]:
    buf = bytearray()
    async for chunk in chunks:
        buf += chunk
        if len(buf) > MAX_LIST_BYTES:
            raise Unreadable
    return _filter_message(bytes(buf), rules)


async def filter_list_events(chunks: AsyncIterator[bytes], rules: ToolRules,
                             listed: Callable[[ListCounts], None]) -> AsyncIterator[bytes]:
    """An SSE answer, event by event as it arrives. `listed` is called before a filtered list is passed on and may
    raise to stop it."""
    parser = SseParser(MAX_LIST_BYTES)

    def rebuild(event: SseEvent) -> bytes:
        if not event.data:  # a comment (keep-alive), or an event that only sets the id
            return event.encode()
        data, counts = _filter_message(event.data, rules)
        if counts is not None:
            listed(counts)
        return event.encode(data)

    async for chunk in chunks:
        for event in parser.feed(chunk):
            yield rebuild(event)
    for event in parser.end():
        yield rebuild(event)


# ---------------------------------------------------------------- server-sent events

_SSE_NEWLINE = re.compile(r"\r\n|\n|\r")
# Atomic, so that the one line break \r\n isn't read as two.
_SSE_BLANK_LINE = re.compile(rb"(?>\r\n|\n|\r){2}")
_PLAIN = re.compile(r"[\x20-\x7e]{1,256}")


@dataclass
class SseEvent:
    data: str | None = None
    event: str | None = None
    id: str | None = None
    retry: str | None = None

    def encode(self, data: bytes | None = None) -> bytes:
        """The event written out again. `data` must be one line. Comment text and unknown fields are left out, so
        a client that splits lines differently can't find an event in them."""
        lines = [f"{k}: {v}".encode() for k, v in (("event", self.event), ("id", self.id), ("retry", self.retry))
                 if v is not None and _PLAIN.fullmatch(v)]
        if self.data is not None:
            lines.append(b"data: " + (data or b""))
        return b"\n".join(lines or [b":"]) + b"\n\n"


class SseParser:
    """Splits a stream into events. Raises Unreadable for one that is over `limit` bytes or not UTF-8."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._buf = bytearray()
        self._scanned = 0  # no blank line starts before this
        self._first = True

    def feed(self, chunk: bytes) -> Iterator[SseEvent]:
        self._buf += chunk
        start = 0
        while m := _SSE_BLANK_LINE.search(self._buf, max(start, self._scanned)):
            block = bytes(self._buf[start:m.start()])
            start = self._scanned = m.end()
            if event := self._parse(block):
                yield event
        del self._buf[:start]
        self._scanned = max(0, len(self._buf) - 3)  # the longest unfinished blank line is \r\n\r
        if len(self._buf) > self._limit:
            raise Unreadable

    def end(self) -> Iterator[SseEvent]:
        """What is left when the stream ends without a blank line. Some clients accept it as an event."""
        block, self._buf = bytes(self._buf), bytearray()
        if event := self._parse(block):
            yield event

    def _parse(self, block: bytes) -> SseEvent | None:
        if len(block) > self._limit:
            raise Unreadable
        if self._first:
            block, self._first = block.removeprefix(b"\xef\xbb\xbf"), False
        try:
            text = block.decode()
        except UnicodeDecodeError:
            raise Unreadable from None
        event, data, empty = SseEvent(), [], True
        for line in _SSE_NEWLINE.split(text):
            if not line:
                continue
            empty = False
            field, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if field == "data":
                data.append(value)
            elif field in ("event", "id", "retry"):
                setattr(event, field, value)
        if data:
            event.data = "\n".join(data)
        return None if empty else event


# ---------------------------------------------------------------- tools/call

UNKNOWN = "unknown"


def _outcome(message: object) -> str | None:
    """None if this isn't the answer to the call (a notification)."""
    if not isinstance(message, dict):
        return None
    if "error" in message:
        return "rpc_error"
    if "result" not in message:
        return None
    result = message["result"]
    if not isinstance(result, dict):
        return UNKNOWN
    match result.get("resultType", "complete"):
        case "input_required":
            return "input_required"
        case "complete":
            return "is_error" if result.get("isError") is True else "ok"
    return UNKNOWN


class OutcomeWatcher:
    """ok, is_error (the tool reported a failure), rpc_error, input_required or unknown. Never raises."""

    def __init__(self, stream: bool) -> None:
        self._parser = SseParser(MAX_WATCHED_BYTES) if stream else None
        self._buf = bytearray()
        self._outcome: str | None = None

    def feed(self, chunk: bytes) -> None:
        if self._outcome is not None:
            return
        if self._parser is not None:
            self._read(lambda: [e.data for e in self._parser.feed(chunk)])
        else:
            self._buf += chunk
            if len(self._buf) > MAX_WATCHED_BYTES:
                self._outcome, self._buf = UNKNOWN, bytearray()

    def result(self) -> str:
        """Call once the answer has ended."""
        if self._outcome is None:
            self._read(lambda: [e.data for e in self._parser.end()] if self._parser is not None else [self._buf])
        return self._outcome or UNKNOWN

    def _read(self, messages: Callable[[], list]) -> None:
        try:
            for data in messages():
                if data and self._outcome is None:
                    self._outcome = _outcome(json.loads(data))
        except (Unreadable, ValueError, RecursionError):
            self._outcome = UNKNOWN
