"""Content inspection of request bodies (phase 5): find secrets and PII in the text a request sends to
the model, then redact, block or just count them according to the tenant's policy; and score the text
for prompt injection (flag or block).

Only text is scanned: chat `content` strings and `text` parts, and completion `prompt` strings. Image
parts, tool-call arguments and token-id prompts are not (known gap, see docs/design.md). Every other kind of
content part is refused, because the model server may read text from it. Injection is
scored only on text from users and tools (and completion prompts): system/developer messages come from
the tenant's own application, assistant turns from the model.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from .config import InputPolicy
from .detectors import Numbering, redact_parts, scan_parts
from .errors import GatewayError
from .injection import score as injection_score


_INJECTION_ROLES = {"user", "tool", "function", None}  # None: completion prompts


@dataclass
class InputReport:
    counts: Counter = field(default_factory=Counter)   # finding type -> count
    actions: dict[str, str] = field(default_factory=dict)  # category found -> action applied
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


def inspect_input(body: dict, policy: InputPolicy, injection_threshold: float = 0.5) -> InputReport:
    """Scan the request's text in place. Raises GatewayError(400) if there is content it can't read
    (unsupported_content_part), or if a category whose action is `block` is found (content_blocked for secrets/PII, prompt_injection_suspected for injection); otherwise
    redacts (`redact`) or only counts (`flag`). Errors never include matched values or rule names."""
    report = InputReport()
    if all(policy.action(c) == "off" for c in ("secrets", "pii", "injection")):
        return report
    _refuse_unknown_content(body)
    hits = []
    score_injection = policy.action("injection") != "off"
    for slots, role in _texts(body):
        texts = [container[key] for container, key in slots]
        if score_injection and role in _INJECTION_ROLES:
            for text in texts:
                s, rules = injection_score(text)
                report.injection = max(report.injection, s)
                report.rules.update(rules)
        found = [f for f in scan_parts(texts) if policy.action(f.category) != "off"]
        if found:
            hits.append((slots, texts, found))
            report.counts.update(f.type for f in found)
            for f in found:
                report.actions[f.category] = policy.action(f.category)
    injection_hit = score_injection and report.injection >= injection_threshold
    if injection_hit:
        report.actions["injection"] = policy.action("injection")
    blocked = sorted({f.type for *_, found in hits for f in found if policy.action(f.category) == "block"})
    if blocked:
        raise GatewayError(400, "content_blocked",
                           f"Request blocked by content policy: it contains {', '.join(blocked)}. "
                           "Remove it and retry.", log_fields=report.log_fields())
    if injection_hit and policy.action("injection") == "block":
        # Rule names stay in the log: telling the caller which rule fired would help them rephrase around it.
        raise GatewayError(400, "prompt_injection_suspected",
                           "Request blocked by content policy: it looks like a prompt-injection attempt.",
                           log_fields=report.log_fields())
    numbering = Numbering()  # one numbering per request: the same value gets the same placeholder everywhere
    for slots, texts, found in hits:
        to_redact = [f for f in found if policy.action(f.category) == "redact"]
        if to_redact:
            for (container, key), text in zip(slots, redact_parts(texts, to_redact, numbering)):
                container[key] = text
    return report
