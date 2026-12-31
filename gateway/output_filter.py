"""Content inspection of model output (phase 5): secrets and PII in what the model generates.

Non-streamed responses are scanned whole. Streamed responses are scanned per choice and per text field
with a holdback window: text is released only once it is `holdback` characters behind the newest text,
and never in the middle of a finding, so a value split across chunks is still caught. A private key or a JWT can be
longer than that, so it is held from its beginning to its end. Block uses the
OpenAI convention: the choice ends with finish_reason "content_filter" and its text stops.

Scanned fields: chat `content`, `reasoning_content` / `reasoning` (thinking models), completion `text`.
Tool-call arguments are not scanned (known gap, as on the input side).
"""
from __future__ import annotations

import json
import re
from collections import Counter

from .config import DirectionPolicy
from .detectors import SECRETS, Finding, _PEM_BEGIN, _PEM_END, open_secret, redact, scan

TEXT_FIELDS = ("content", "reasoning_content", "reasoning")
_HOLD_MAX = 65_536  # a held private key or JWT longer than this is released as one redacted finding
_END_OVERLAP = 64   # searched again with every chunk, to catch an END line split across chunks


def scan_output(text: str, final: bool) -> list[Finding]:
    """scan(), plus: at the end of the text (`final`), a private-key BEGIN with no END is a finding to
    the end of the text. Output cut off by max_tokens must not leak half a key."""
    found = scan(text)
    if final:
        begins = list(_PEM_BEGIN.finditer(text))
        if begins:
            last = begins[-1]
            if not _PEM_END.search(text, last.end()) and not any(f.start <= last.start() < f.end for f in found):
                found.append(Finding("private_key", SECRETS, last.start(), len(text)))
                found.sort(key=lambda f: f.start)
    return found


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


def _apply(text: str, findings: list[Finding], policy: DirectionPolicy, numbering: dict) -> tuple[str, bool]:
    """(new text, blocked). Findings with action off must already be removed."""
    if any(policy.action(f.category) == "block" for f in findings):
        return "", True
    return redact(text, [f for f in findings if policy.action(f.category) == "redact"], numbering), False


def _live(findings: list[Finding], policy: DirectionPolicy) -> list[Finding]:
    return [f for f in findings if policy.action(f.category) != "off"]


# ---------------------------------------------------------------- non-streamed

def inspect_response(body: dict, policy: DirectionPolicy) -> OutputReport:
    """Scan a chat/completions response body in place."""
    report, numbering = OutputReport(), {}
    for choice in body.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        slots = [(choice, "text")]
        if isinstance(choice.get("message"), dict):
            slots = [(choice["message"], k) for k in TEXT_FIELDS]
        for container, key in slots:
            text = container.get(key)
            if not isinstance(text, str) or not text:
                continue
            found = _live(scan_output(text, final=True), policy)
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
    return report


# ---------------------------------------------------------------- streamed

class _TextStream:
    """One choice's text field: holds back the newest `holdback` characters, and a private key or JWT that has begun
    until it ends."""

    def __init__(self, policy: DirectionPolicy, holdback: int, numbering: dict, report: OutputReport) -> None:
        self.policy, self.holdback, self.numbering, self.report = policy, holdback, numbering, report
        self.pending = ""
        self.blocked = False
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
        found = _live(scan_output(text, final), self.policy)
        cut = len(text) if final else max(0, len(text) - self.holdback)
        if not final:
            for f in found:
                if f.start < cut < f.end:
                    cut = f.start            # never release part of a finding
            self._held_until = None
            begun = open_secret(text) if self.policy.action(SECRETS) != "off" else None
            if begun and begun[1] <= cut:  # equal: a JWT may already be a finding, but it can still go on
                typ, start, end = begun
                if len(text) - start <= _HOLD_MAX:
                    cut, self._held_until = start, end
                else:
                    found = [f for f in found if f.end <= start] + [Finding(typ, SECRETS, start, len(text))]
                    cut = len(text)
                    if self.policy.action(SECRETS) != "flag":
                        self._dropped_until = end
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


def _readable(choices) -> bool:
    """Whether the text of an event is where process() looks for it, and nowhere else."""
    return isinstance(choices, list) and all(
        isinstance(c, dict) and isinstance(c.get("index", 0), int) and isinstance(c.get("delta", {}), dict)
        and all(isinstance(where.get(k), str | None) for where in (c, c.get("delta", {})) for k in (*TEXT_FIELDS, "text"))
        for c in choices)


def _sse(obj: dict) -> bytes:
    return b"data: " + json.dumps(obj, separators=(",", ":")).encode() + b"\n\n"


class StreamFilter:
    """Rewrites SSE events of a streamed chat/completions response. Every event is written anew, so nothing that wasn't
    parsed is passed on; one that can't be parsed is dropped and counted in `dropped`."""

    def __init__(self, policy: DirectionPolicy, holdback: int) -> None:
        self.policy, self.holdback = policy, holdback
        self.report = OutputReport()
        self._numbering: dict = {}
        self._streams: dict[tuple[int, str], _TextStream] = {}
        self._blocked: set[int] = set()
        self._finished: set[int] = set()
        self._template: dict | None = None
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
        if not isinstance(obj, dict) or obj.get("choices") is not None and not _readable(obj["choices"]):
            self.dropped += 1
            return b""
        if not obj.get("choices"):
            return _sse(obj)                 # the usage chunk (choices: []), or an error
        self._template = obj
        kept = []
        for choice in obj["choices"]:
            idx = choice.get("index", 0)
            if idx in self._blocked:
                continue                     # this choice already ended with content_filter
            chat = isinstance(choice.get("delta"), dict)
            container = choice["delta"] if chat else choice
            fields = TEXT_FIELDS if chat else ("text",)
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
