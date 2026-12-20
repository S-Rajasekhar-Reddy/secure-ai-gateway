"""Content inspection of request bodies (phase 5): find secrets and PII in the text a request sends to
the model, then redact, block or just count them according to the tenant's policy.

Only text is scanned: chat `content` strings and `text` parts, and completion `prompt` strings. Image
parts, tool-call arguments and token-id prompts are not (known gap, see docs/design.md).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from .config import DirectionPolicy
from .detectors import scan, redact
from .errors import GatewayError


@dataclass
class InputReport:
    counts: Counter = field(default_factory=Counter)   # finding type -> count
    actions: dict[str, str] = field(default_factory=dict)  # category found -> action applied

    def log_fields(self) -> dict:
        if not self.counts:
            return {}
        return {"input_findings": dict(sorted(self.counts.items())), "input_actions": self.actions}


def _text_slots(body: dict) -> Iterator[tuple[object, object]]:
    """(container, key) for every text field the model will read; container[key] is a str."""
    messages = body.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                yield msg, "content"
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                        yield part, "text"
    prompt = body.get("prompt")
    if isinstance(prompt, str):
        yield body, "prompt"
    elif isinstance(prompt, list):
        for i, p in enumerate(prompt):
            if isinstance(p, str):
                yield prompt, i


def inspect_input(body: dict, policy: DirectionPolicy) -> InputReport:
    """Scan the request's text in place. Raises GatewayError(400, content_blocked) if a category whose
    action is `block` is found; otherwise redacts (`redact`) or only counts (`flag`) findings.
    The error names finding types, never values."""
    report = InputReport()
    slots = []
    for container, key in _text_slots(body):
        text = container[key]
        found = [f for f in scan(text) if policy.action(f.category) != "off"]
        if found:
            slots.append((container, key, text, found))
            report.counts.update(f.type for f in found)
            for f in found:
                report.actions[f.category] = policy.action(f.category)
    blocked = sorted({f.type for *_, found in slots for f in found if policy.action(f.category) == "block"})
    if blocked:
        raise GatewayError(400, "content_blocked",
                           f"Request blocked by content policy: it contains {', '.join(blocked)}. "
                           "Remove it and retry.", log_fields=report.log_fields())
    numbering: dict = {}  # one numbering per request: the same value gets the same placeholder everywhere
    for container, key, text, found in slots:
        to_redact = [f for f in found if policy.action(f.category) == "redact"]
        if to_redact:
            container[key] = redact(text, to_redact, numbering)
    return report
