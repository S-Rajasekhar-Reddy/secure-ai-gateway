"""Content inspection of request bodies (phase 5): find secrets and PII in what a request sends to
the model, then redact, block or just count them according to the tenant's policy; and score the text
for prompt injection (flag or block).

Text is scanned as the model reads it: chat `content` strings and `text` parts, and completion `prompt` strings. Since
phase 7 every other string of the request is scanned as well, object keys included; where a placeholder would break the
field, `redact` refuses the request instead (_treatment). Not read: what an image shows, and prompts of token ids (known
gaps, see docs/design.md). Content parts other than `text` and `image_url` are refused, because the model server may read
text from them. Injection is scored only on text from users and tools (and completion prompts): system/developer messages
come from the tenant's own application, assistant turns from the model.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from .config import InputPolicy
from .detectors import SECRETS, Finding, Numbering, has_findings, redact_parts, scan_disguised
from .errors import GatewayError
from .injection import score as injection_score
from .json_text import Slot, strings

_INJECTION_ROLES = {"user", "tool", "function", None}  # None: completion prompts
_STRENGTH = ("off", "flag", "redact", "block")


@dataclass
class InputReport:
    counts: Counter = field(default_factory=Counter)   # finding type -> count
    actions: dict[str, str] = field(default_factory=dict)  # category found -> strongest action applied
    injection: float = 0.0                              # highest injection score over scored slots
    rules: set[str] = field(default_factory=set)        # injection rules that fired anywhere

    def log_fields(self) -> dict:
        out = {}
        if self.counts:
            out = {"input_findings": dict(sorted(self.counts.items())), "input_actions": dict(self.actions)}
        if self.rules:  # logged whenever a rule fires, even below the threshold, for tuning
            out["injection_score"] = self.injection
            out["injection_rules"] = sorted(self.rules)
            if "injection" in self.actions:
                out.setdefault("input_actions", {})["injection"] = self.actions["injection"]
        return out


def _texts(body: dict) -> Iterator[tuple[list[tuple[object, object]], str | None]]:
    """([(container, key), ...], role) for every text the model will read; container[key] is a str. The text parts of one
    message are one text."""
    messages = body.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content, role = msg.get("content"), str(msg.get("role", "user"))
            if isinstance(content, str):
                yield [(msg, "content")], role
            elif isinstance(content, list):
                if parts := [(part, "text") for part in content if part["type"] == "text"]:
                    yield parts, role
    prompt = body.get("prompt")
    if isinstance(prompt, str):
        yield [(body, "prompt")], None
    elif isinstance(prompt, list):  # a batch: each is a prompt of its own
        yield from (([(prompt, i)], None) for i, p in enumerate(prompt) if isinstance(p, str))


# ---------------------------------------------------------------- every other field

# How `redact` treats a value in a field that isn't message content or a prompt.
_TEXT = "text"    # a placeholder does no harm: replace it
_FIXED = "fixed"  # a placeholder would change what the request does, or make it invalid: refuse the request
_ID = "id"        # as _FIXED for secrets. Personal data is only counted: 0.26% of random tool-call ids have a phone, card or
                  # Aadhaar number in them, and refusing those would break conversations at random
_URL = "url"      # as _ID, but a presigned URL's key id is only counted too

_FIELDS = {"user": _TEXT, "safety_identifier": _TEXT, "metadata": _TEXT, "suffix": _TEXT, "documents": _TEXT,
           "chat_template_kwargs": _TEXT, "request_id": _ID, "session_id": _ID, "cache_salt": _ID, "prompt_cache_key": _ID}
_MESSAGE_FIELDS = {"name": _TEXT, "refusal": _TEXT, "reasoning_content": _TEXT, "reasoning": _TEXT, "tool_call_id": _ID}
# Fields that hold a JSON schema or tool definitions, and what in them is only read, not applied.
_SCHEMAS = frozenset({"tools", "functions", "response_format", "structured_outputs", "guided_json"})
_NOTES = frozenset({"description", "title", "examples", "example", "$comment"})
_PRESIGNED = ("?X-Amz-Credential=", "&X-Amz-Credential=")
_SHORTEST = 6  # characters of the shortest value a detector finds: a@b.io


def _treatment(slot: Slot) -> str:
    if slot.is_name:
        return _FIXED
    top, *below = slot.path
    if top != "messages":
        return _TEXT if top in _SCHEMAS and slot.noted else _FIELDS.get(top, _FIXED)
    match below[1:]:
        case [str(name)]:
            return _MESSAGE_FIELDS.get(name, _FIXED)
        case ["content", int(), "image_url"] | ["content", int(), "image_url", "url"]:
            return _URL
        case ["content", int(), "uuid"] | ["tool_calls", int(), "id"]:
            return _ID
        case ["function_call", "arguments", *_] | ["tool_calls", int(), "function", "arguments", *_]:
            return _TEXT
    return _FIXED


class _Arguments:
    """The arguments of a tool call: JSON in a string. Scanned as the values it holds, because escapes (\\u0041KIA...) hide a
    value from a scan of the string, and written again if they change."""

    def __init__(self, slot: Slot) -> None:
        self.slot, self.values, self.rewrite = slot, [], False

        def pairs(items):
            self.rewrite = self.rewrite or len({k for k, _ in items}) < len(items)  # a repeated key hides the first value
            return dict(items)
        self.parsed = json.loads(slot.text, object_pairs_hook=pairs)
        if isinstance(self.parsed, (dict, list)):
            self.values = [s._replace(path=slot.path) for s in strings(self.parsed, numbers=True)]
        else:
            raise ValueError("a bare value")

    def write(self) -> None:
        self.slot.container[self.slot.key] = json.dumps(self.parsed, ensure_ascii=False)


def _other_strings(body: dict, read: set[tuple[int, object]]) -> tuple[list[Slot], list[_Arguments]]:
    """Every string of the request but `read` (what _texts gives) and the model, whose name has been checked; and the
    tool-call arguments whose values are among them."""
    slots, arguments = [], []
    for slot in strings(body, skip=lambda path, key: not path and key == "model", notes=_NOTES):
        if not slot.is_name:
            if (id(slot.container), slot.key) in read:
                continue
            if slot.key == "arguments" and _treatment(slot) == _TEXT and slot.path[0] == "messages":
                try:
                    arguments.append(args := _Arguments(slot))
                    slots += args.values
                    continue
                except (ValueError, RecursionError):
                    pass  # not JSON: plain text
        slots.append(slot)
    return [s for s in slots if len(s.text) >= _SHORTEST], arguments


def _applied(finding: Finding, slot: Slot, policy: InputPolicy) -> str:
    """The action for a finding in a field that isn't message content."""
    action, how = policy.action(finding.category), _treatment(slot)
    if action in ("off", "flag") or how == _TEXT:
        return action
    if how in (_ID, _URL) and finding.category != SECRETS:
        return "flag"
    if how == _URL and finding.type == "aws_access_key" and slot.text[:finding.start].endswith(_PRESIGNED):
        return "flag"
    return "block"


def _refuse_unknown_content(body: dict) -> None:
    """Raise a 400 for message content that is neither text, nor a list of `text` and `image_url` parts. vLLM 0.33.0 also
    reads text from plain strings in the list, from parts of type refusal, thinking, input_text, output_text and
    tool_reference, and with a `uuid` from other fields of a part than its type says."""
    messages = body.get("messages")
    for i, msg in enumerate(messages if isinstance(messages, list) else []):
        content = msg.get("content") if isinstance(msg, dict) else None
        if content is None or isinstance(content, str):
            continue
        what, parts = None, content
        if not isinstance(content, list):
            what, parts = "content that is neither a string nor a list", []
        for part in parts:
            typ = part.get("type") if isinstance(part, dict) else None
            if not isinstance(part, dict):
                what = "a content part that is not an object"
            elif not isinstance(typ, str):
                what = "a content part without a type"
            elif typ not in ("text", "image_url"):
                what = f"a content part of type {typ[:40]!r}"
            elif typ == "text" and (not isinstance(part.get("text"), str) or "uuid" in part):
                what = "a content part of type 'text' whose text is not a string, or that has a 'uuid'"
            elif typ == "image_url" and "image_url" not in part:
                what = "a content part of type 'image_url' without an 'image_url'"
            if what:
                break
        if what:  # the type goes to the caller only: it can hold anything, so it isn't logged
            raise GatewayError(400, "unsupported_content_part", f"messages[{i}] has {what}. Supported: 'text' and "
                               "'image_url' parts, or a string.")


def _find(texts: list[str], policy: InputPolicy) -> list[Finding]:
    found, hidden = scan_disguised(texts)
    return [f for f in (*hidden, *found) if policy.action(f.category) != "off"]


def _outermost(findings: list[Finding]) -> list[Finding]:
    """Without those inside another: a part with a disguised value in it is replaced as a whole."""
    out: list[Finding] = []
    for f in sorted(findings, key=lambda f: (f.start, -f.end)):
        if not out or f.start >= out[-1].end:
            out.append(f)
    return out


def _field_name(slot: Slot) -> str:
    """For the error message: the top-level field, unless the caller made its name up."""
    return repr(slot.path[0]) if re.fullmatch("[a-z_]{1,32}", str(slot.path[0])) else "another field"


def inspect_input(body: dict, policy: InputPolicy, injection_threshold: float = 0.5) -> InputReport:
    """Scan the request in place. Raises GatewayError(400) if there is content it can't read
    (unsupported_content_part), or if a category whose action is `block` is found (content_blocked for secrets/PII,
    prompt_injection_suspected for injection); otherwise redacts (`redact`) or only counts (`flag`). `redact` is content_blocked
    too where a placeholder would break the field. Errors never include matched values or rule names."""
    report = InputReport()
    if all(policy.action(c) == "off" for c in ("secrets", "pii", "injection")):
        return report
    _refuse_unknown_content(body)
    hits: list[tuple[list, list[str], list[Finding], list[str]]] = []  # (slots, their texts, findings, the action for each)
    score_injection = policy.action("injection") != "off"
    read = set()
    for slots, role in _texts(body):
        read.update((id(container), key) for container, key in slots)
        texts = [container[key] for container, key in slots]
        if score_injection and role in _INJECTION_ROLES:
            for text in texts:
                s, rules = injection_score(text)
                report.injection = max(report.injection, s)
                report.rules.update(rules)
        if found := _find(texts, policy):
            hits.append((slots, texts, found, [policy.action(f.category) for f in found]))
    if policy.action("secrets") == policy.action("pii") == "off":
        others, arguments = [], []
    else:
        others, arguments = _other_strings(body, read)
    where = set()
    # One scan of all of them first: usually there is nothing to find. Only private keys go on after a line break, and what
    # looks like one here is looked at again below.
    if others and has_findings("\n".join(s.text for s in others)):
        for slot in others:
            if found := _find([slot.text], policy):
                actions = [_applied(f, slot, policy) for f in found]
                hits.append(([slot], [slot.text], found, actions))
                if "block" in actions:
                    where.add(_field_name(slot))
    for *_, found, actions in hits:
        report.counts.update(f.type for f in found)
        for f, action in zip(found, actions):
            if _STRENGTH.index(action) > _STRENGTH.index(report.actions.get(f.category, "off")):
                report.actions[f.category] = action
    injection_hit = score_injection and report.injection >= injection_threshold
    if injection_hit:
        report.actions["injection"] = policy.action("injection")
    blocked = sorted({f.type for *_, found, actions in hits for f, a in zip(found, actions) if a == "block"})
    if blocked:
        fields = f" (in {', '.join(sorted(where))})" if where else ""  # not obvious to the caller, unlike message content
        raise GatewayError(400, "content_blocked", f"Request blocked by content policy: it contains {', '.join(blocked)}{fields}. "
                           "Remove it and retry.", log_fields=report.log_fields())
    if injection_hit and policy.action("injection") == "block":
        # Rule names stay in the log: telling the caller which rule fired would help them rephrase around it.
        raise GatewayError(400, "prompt_injection_suspected",
                           "Request blocked by content policy: it looks like a prompt-injection attempt.",
                           log_fields=report.log_fields())
    numbering = Numbering()  # one numbering per request: the same value gets the same placeholder everywhere
    changed = set()
    for slots, texts, found, actions in hits:
        if to_redact := _outermost([f for f, action in zip(found, actions) if action == "redact"]):
            for (container, key, *_), text in zip(slots, redact_parts(texts, to_redact, numbering)):
                container[key] = text
                changed.add(id(container))
    for args in arguments:
        if args.rewrite or any(id(s.container) in changed for s in args.values):
            args.write()
    return report
