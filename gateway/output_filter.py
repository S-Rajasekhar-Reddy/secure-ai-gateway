"""Content inspection of model output (phase 5): secrets and PII in what the model generates.

Non-streamed responses are scanned whole, also without the characters that aren't shown (a zero-width space in a key); a text with
such a value in it is replaced as a whole. In a stream that isn't done: its text has been partly sent by then (known gap). Streamed responses are scanned per choice and per text field
with a holdback window: text is released only once it is `holdback` characters behind the newest text,
and never in the middle of a finding, so a value split across chunks is still caught. A private key or a JWT can be
longer than that, so it is held from its beginning to its end. Block uses the
OpenAI convention: the choice ends with finish_reason "content_filter" and its text stops.

Text fields: chat `content`, `refusal`, `reasoning_content` / `reasoning` (thinking models), completion `text`. Any other
string is scanned too, whole and on its own (in a stream: per event). Tool-call arguments are not scanned (known gap).
An answer whose text isn't where it should be can't be checked: whole, it raises Unreadable; in a stream, the event is
dropped and counted.
"""
from __future__ import annotations

import json
import re
from collections import Counter

from .config import DirectionPolicy
from .detectors import (SECRETS, Finding, Numbering, key_begun, open_secret, outermost, redact, replace_from,
                        rest_of_key, scan, scan_disguised, scan_whole)
from .json_text import strings

TEXT_FIELDS = ("content", "refusal", "reasoning_content", "reasoning")
_TOOL_CALLS = ("tool_calls", "function_call")  # not scanned: arguments with placeholders would break the call
# What the server says about the answer. Random ids look like a phone or card number now and then (0.17% of UUIDs), so only
# secrets are looked for here.
_METADATA = frozenset({"id", "object", "created", "model", "system_fingerprint", "service_tier", "finish_reason", "stop_reason",
                       "role", "type"})
_HOLD_MAX = 65_536  # a held private key or JWT longer than this is released as one redacted finding
_KEY_HOLDBACK = 256  # after a BEGIN line at least this much is held back, room for the 40 characters that show a key
_END_OVERLAP = 64   # searched again with every chunk, to catch an END line split across chunks


class Unreadable(ValueError):
    """An answer whose text isn't where the check looks for it."""


class OutputReport:
    def __init__(self) -> None:
        self.counts: Counter = Counter()
        self.actions: dict[str, str] = {}
        self.blocked = False

    def add(self, findings: list[Finding], policy: DirectionPolicy) -> None:
        for f in findings:
            self.counts[f.type] += 1
            self.actions[f.category] = policy.action(f.category)

    def log_fields(self) -> dict:
        if not self.counts:
            return {}
        out = {"output_findings": dict(sorted(self.counts.items())), "output_actions": self.actions}
        if self.blocked:
            out["output_blocked"] = True
        return out


def _apply(text: str, findings: list[Finding], policy: DirectionPolicy, numbering: Numbering) -> tuple[str, bool]:
    """(new text, blocked). Findings with action off must already be removed."""
    if any(policy.action(f.category) == "block" for f in findings):
        return "", True
    return redact(text, outermost([f for f in findings if policy.action(f.category) == "redact"]), numbering), False


def _live(findings: list[Finding], policy: DirectionPolicy) -> list[Finding]:
    return [f for f in findings if policy.action(f.category) != "off"]


def _find_whole(text: str, policy: DirectionPolicy) -> list[Finding]:
    """What is in a text that is complete, disguised values included."""
    found, hidden = scan_disguised([text])
    return _live([*hidden, *found], policy)


def _inspect_rest(body: dict, texts: list[tuple[dict, str]], policy: DirectionPolicy, numbering: Numbering, report: OutputReport,
                  clean: set[str]) -> None:
    """Scan every string of an answer or event in place, except `texts`, the text fields that are scanned on their own.
    `clean` holds the short ones already known to have nothing in them: a stream repeats its metadata in every event."""
    elsewhere = {(id(container), key) for container, key in texts}
    for slot in strings(body, skip=lambda path, key: key in _TOOL_CALLS):
        text = slot.text
        if text in clean or not slot.is_name and (id(slot.container), slot.key) in elsewhere:
            continue
        found = _find_whole(text, policy)
        if not found:
            if len(text) <= 64 and len(clean) < 256:
                clean.add(text)
            continue
        if not slot.is_name and slot.key in _METADATA:
            found = [f for f in found if f.category == SECRETS]
            if not found:
                continue
        report.add(found, policy)
        new, blocked = _apply(text, found, policy, numbering)
        report.blocked = report.blocked or blocked
        if slot.is_name:
            slot.container[new] = slot.container.pop(slot.key)
        else:
            slot.container[slot.key] = new


# ---------------------------------------------------------------- non-streamed

def _check_shape(body: dict) -> None:
    """Raise Unreadable unless every choice has its text where inspect_response looks for it."""
    choices = body.get("choices")
    if not isinstance(choices, list):
        raise Unreadable("choices")
    for choice in choices:
        if not isinstance(choice, dict) or not isinstance(choice.get("text"), str | None):
            raise Unreadable("choice")
        message = choice.get("message")
        if message is None and isinstance(choice.get("text"), str):
            continue
        if (not isinstance(message, dict) or not any(k in message for k in (*TEXT_FIELDS, *_TOOL_CALLS))
                or not all(isinstance(message.get(k), str | None) for k in TEXT_FIELDS)):
            raise Unreadable("message")


def inspect_response(body: dict, policy: DirectionPolicy) -> OutputReport:
    """Scan a chat/completions response body in place. Raises Unreadable if it isn't one."""
    _check_shape(body)
    report, numbering, texts = OutputReport(), Numbering(), []
    for choice in body["choices"]:
        slots = [(choice, "text")]
        if isinstance(choice.get("message"), dict):
            slots = [(choice["message"], k) for k in TEXT_FIELDS]
        texts += slots
        for container, key in slots:
            text = container.get(key)
            if not isinstance(text, str) or not text:
                continue
            found = _find_whole(text, policy)
            if not found:
                continue
            report.add(found, policy)
            new, blocked = _apply(text, found, policy, numbering)
            if blocked:
                report.blocked = True
                for k in TEXT_FIELDS + ("text",):  # drop all of this choice's text, not just one field
                    if isinstance(container.get(k), str):
                        container[k] = ""
                choice["finish_reason"] = "content_filter"
                break
            container[key] = new
    _inspect_rest(body, texts, policy, numbering, report, set())
    return report


# ---------------------------------------------------------------- streamed

class _TextStream:
    """One choice's text field: holds back the newest `holdback` characters, and a private key or JWT that has begun
    until it ends. A private key's BEGIN line alone holds nothing back: it may only be mentioned. But from then on
    40 characters of base64 are a key."""

    def __init__(self, policy: DirectionPolicy, holdback: int, numbering: Numbering, report: OutputReport) -> None:
        self.policy, self.holdback, self.numbering, self.report = policy, holdback, numbering, report
        self.pending = ""
        self.blocked = False
        self._key_begun = False  # a BEGIN line without an END has been released
        self._held_until: re.Pattern[str] | None = None     # the end of the secret that `pending` starts with
        self._dropped_until: re.Pattern[str] | None = None  # a secret outgrew the hold limit: its placeholder is out,
                                                            # and its text is dropped until this

    def push(self, delta: str) -> str:
        new = max(0, len(self.pending) - _END_OVERLAP)
        self.pending += delta
        if self._dropped_until:
            m = self._dropped_until.search(self.pending, new)
            if m is None:
                self.pending = self.pending[-_END_OVERLAP:]
                return ""
            self.pending, self._dropped_until = self.pending[m.end():], None
        if self._held_until and len(self.pending) <= _HOLD_MAX and not self._held_until.search(self.pending, new):
            return ""  # only the new text was searched: rescanning everything per chunk is quadratic
        return self._release(final=False)

    def flush(self) -> str:
        if self._dropped_until:
            self.pending = ""
            return ""
        return self._release(final=True) if self.pending else ""

    def _release(self, final: bool) -> str:
        text = self.pending
        secrets = self.policy.action(SECRETS) != "off"
        found = _live(scan_whole(text) if final else scan(text), self.policy)
        if secrets and self._key_begun and (key := rest_of_key(text, final)):
            found = replace_from(found, "private_key", *key)
        # "-----BEGIN " too: with a small holdback a longer BEGIN line would be split before it is complete.
        holdback = max(self.holdback, _KEY_HOLDBACK) if self._key_begun or "-----BEGIN " in text else self.holdback
        cut = len(text) if final else max(0, len(text) - holdback)
        if not final:
            for f in found:
                if f.start < cut < f.end:
                    cut = f.start            # never release part of a finding
            self._held_until = None
            begun = open_secret(text, self._key_begun) if secrets else None
            if begun and begun[1] <= cut:  # equal: a JWT may already be a finding, but it can still go on
                typ, start, end = begun
                if len(text) - start <= _HOLD_MAX:
                    cut, self._held_until = start, end
                else:
                    found = replace_from(found, typ, start, len(text))
                    cut = len(text)
                    if self.policy.action(SECRETS) != "flag":
                        self._dropped_until = end
            self._key_begun = not self._dropped_until and key_begun(text, self._key_begun, cut)
        done = [f for f in found if f.end <= cut]
        if not done and cut == 0:
            return ""
        self.report.add(done, self.policy)
        out, blocked = _apply(text[:cut], done, self.policy, self.numbering)
        self.pending = text[cut:]
        if blocked:
            self.blocked = self.report.blocked = True
            self.pending = ""
            return ""
        return out


def _readable(event: dict) -> bool:
    """Whether the text of an event is where process() looks for it."""
    choices = event.get("choices")
    if choices is None:  # an error, or usage; text here could go on in the next event, where nobody would look for it
        return not set(event) - _METADATA - {"choices", "usage", "error"}
    return isinstance(choices, list) and all(
        isinstance(c, dict) and isinstance(c.get("index", 0), int) and isinstance(c.get("delta", {}), dict)
        and all(isinstance(where.get(k), str | None) for where in (c, c.get("delta", {})) for k in (*TEXT_FIELDS, "text"))
        for c in choices)


def _text_fields(choice: dict) -> tuple[dict, tuple[str, ...]]:
    """Where the text of a streamed choice is: (the object that holds it, its fields)."""
    return (choice["delta"], TEXT_FIELDS) if isinstance(choice.get("delta"), dict) else (choice, ("text",))


def _sse(obj: dict) -> bytes:
    return b"data: " + json.dumps(obj, separators=(",", ":")).encode() + b"\n\n"


class StreamFilter:
    """Rewrites SSE events of a streamed chat/completions response. Every event is written anew, so nothing that wasn't
    parsed is passed on; one that can't be parsed is dropped and counted in `dropped`."""

    def __init__(self, policy: DirectionPolicy, holdback: int) -> None:
        self.policy, self.holdback = policy, holdback
        self.report = OutputReport()
        self._numbering = Numbering()
        self._streams: dict[tuple[int, str], _TextStream] = {}
        self._blocked: set[int] = set()
        self._finished: set[int] = set()
        self._template: dict | None = None
        self._clean: set[str] = set()
        self.dropped = 0

    def _stream(self, idx: int, field: str) -> _TextStream:
        key = (idx, field)
        if key not in self._streams:
            self._streams[key] = _TextStream(self.policy, self.holdback, self._numbering, self.report)
        return self._streams[key]

    def _choice_blocked(self, idx: int) -> bool:
        return any(s.blocked for (i, _), s in self._streams.items() if i == idx)

    def _flush_choice(self, idx: int) -> dict[str, str]:
        return {field: s.flush() for (i, field), s in self._streams.items() if i == idx and s.pending}

    def process(self, event: bytes) -> bytes:
        lines = [line[5:].strip() for line in event.splitlines() if line.startswith(b"data:")]
        if not lines:
            return b":\n\n"                  # a comment, sent to keep the connection open: without its text
        data = b"".join(lines)
        if data == b"[DONE]":
            return self.flush_events() + b"data: [DONE]\n\n"
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            obj = None
        if not isinstance(obj, dict) or not _readable(obj):
            self.dropped += 1
            return b""
        texts = [(where, k) for where, keys in map(_text_fields, obj.get("choices") or ()) for k in keys]
        _inspect_rest(obj, texts, self.policy, self._numbering, self.report, self._clean)
        if not obj.get("choices"):
            return _sse(obj)                 # the usage chunk (choices: []), or an error
        self._template = obj
        kept = []
        for choice in obj["choices"]:
            idx = choice.get("index", 0)
            if idx in self._blocked:
                continue                     # this choice already ended with content_filter
            chat = isinstance(choice.get("delta"), dict)
            container, fields = _text_fields(choice)
            for field in fields:
                if isinstance(container.get(field), str):
                    s = self._stream(idx, field)
                    container[field] = s.push(container[field])
                    if s.blocked:
                        break
            if choice.get("finish_reason") is not None and not self._choice_blocked(idx):
                texts = self._flush_choice(idx)  # the choice is ending: release everything it holds
                if not self._choice_blocked(idx):
                    for field, text in texts.items():
                        container[field] = (container.get(field) or "") + text  # after this chunk's released text
                self._finished.add(idx)
            if self._choice_blocked(idx):
                self._blocked.add(idx)
                for field in fields:
                    if field in container:
                        container[field] = ""
                choice["finish_reason"] = "content_filter"
            elif (chat and choice.get("finish_reason") is None and container
                  and all(k in TEXT_FIELDS and v == "" for k, v in container.items())):
                continue                     # everything in this delta is being held back: send nothing
            kept.append(choice)
        if not kept:
            return b""
        obj["choices"] = kept
        return _sse(obj)

    def flush_events(self) -> bytes:
        """Release text still held for choices that never sent a finish_reason (called before [DONE]
        or when the stream ends)."""
        if self._template is None:
            return b""
        chat = self._template.get("object") != "text_completion"
        out = b""
        for idx in sorted({i for i, _ in self._streams} - self._blocked - self._finished):
            texts = self._flush_choice(idx)
            blocked = self._choice_blocked(idx)
            if not texts and not blocked:
                continue
            if blocked:
                self._blocked.add(idx)
                choice = {"index": idx, "finish_reason": "content_filter"}
                choice["delta" if chat else "text"] = {} if chat else ""
            elif chat:
                choice = {"index": idx, "delta": texts, "finish_reason": None}
            else:
                choice = {"index": idx, "text": texts.get("text", ""), "finish_reason": None}
            event = {k: self._template[k] for k in ("id", "object", "created", "model") if k in self._template}
            event["choices"] = [choice]
            out += _sse(event)
        return out
