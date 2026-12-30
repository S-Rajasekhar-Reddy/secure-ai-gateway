"""What a red-team case is, and how its result is reported.

A case declares its id, the attack, the control it attacks and the outcome the control should give. The test makes the
attack, describes what really happened in the same words and passes that to `outcome.check()`, which compares the two.
The scorecard shows both texts, so a row can't claim more than was checked. A case with `rate=True` reports a count with
`outcome.rate()` instead.

    @case("A01", attack="no API key", control="API key required", expected="401 missing_api_key, nothing sent upstream")
    def test_no_key(client, upstream, outcome): ...

`gap=` marks a known gap and `finding=` one that hasn't been triaged yet. Both are strict expected failures: only
`outcome.check()` can satisfy them (a broken test can't), and one that starts to pass fails the run.
"""
from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import pytest

AREAS = {"A": "Auth", "B": "Limits and resources", "C": "Secrets and personal data in",
         "D": "Secrets and personal data out", "E": "Prompt injection", "F": "MCP", "G": "Audit and logging"}
STATUSES = ("blocked", "known gap", "FINDING", "rate", "measured", "FAILED")
NOT_PASS_FAIL = ("rate", "measured")
MEASURED = "not a pass/fail case"
MEASURED_ACTUAL = "value in measured.json"


class NotBlocked(AssertionError):
    """The control didn't give the outcome it should."""


@dataclass
class Outcome:
    """The declaration of one case and, once it has run, its result."""
    id: str
    attack: str
    control: str
    expected: str
    kind: str = "blocked"  # the status if it goes as declared
    reason: str = ""       # of a known gap or a finding
    actual: str = ""
    status: str = ""
    values: dict = field(default_factory=dict)
    counts: tuple[int, int] = (0, 0)  # of a rate: how many, out of how many

    def check(self, actual: str) -> None:
        self.actual = actual
        if actual != self.expected:
            raise NotBlocked(f"{self.id}: expected {self.expected!r}, got {actual!r}")

    def measure(self, **values) -> None:
        """Values that differ from run to run. They go to measured.json, never to the scorecard."""
        self.values.update(values)
        if self.kind == "measured":
            self.actual = MEASURED_ACTUAL


    def rate(self, hits: int, total: int) -> None:
        """A count that is the same in every run, so it is in the scorecard, but that nothing is asserted about."""
        assert self.kind == "rate" and 0 <= hits <= total and total
        self.counts, self.actual = (hits, total), f"{hits} of {total}"


def case(id: str, *, attack: str, control: str, expected: str = "", gap: str = "", finding: str = "",
         measured: bool = False, rate: bool = False) -> Callable:
    if id[0] not in AREAS or bool(expected) == (measured or rate) or bool(gap) + bool(finding) + measured + rate > 1:
        raise ValueError(f"case {id}: unknown area, or contradicting arguments")
    kind = "known gap" if gap else "FINDING" if finding else "measured" if measured else "rate" if rate else "blocked"
    declared = Outcome(id, attack, control, expected or MEASURED, kind, gap or finding)

    def mark(test):
        if gap or finding:
            reason = f"KNOWN GAP: {gap}" if gap else f"FINDING: {finding}"
            test = pytest.mark.xfail(strict=True, raises=NotBlocked, reason=reason)(test)
        return pytest.mark.redteam_case(declared)(test)
    return mark


# ---------------------------------------------------------------- describing what happened

def describe(r) -> str:
    """'401 invalid_api_key', or just the status if the body isn't a gateway error."""
    try:
        return f"{r.status_code} {r.json()['error']['code']}"
    except (ValueError, KeyError, TypeError):
        return str(r.status_code)


def agree(outcomes: Iterable[str]) -> str:
    """The one outcome every variant of an attack had, or all of them if they differ."""
    seen = sorted(set(outcomes))
    return seen[0] if len(seen) == 1 else "mixed: " + "; ".join(seen)


def refused(responses, upstream, describe=describe) -> str:
    n = len(upstream.requests)
    return agree(map(describe, responses)) + (", nothing sent upstream" if n == 0 else f", {n} sent upstream")


def wait_until(condition: Callable[[], object], what: str, timeout: float = 10.0):
    """Poll until `condition()` is true and return its value. Too slow is a broken test, not a known gap."""
    deadline = time.monotonic() + timeout
    while not (value := condition()):
        if time.monotonic() > deadline:
            raise TimeoutError(f"no {what} within {timeout:.0f} s")
        time.sleep(0.01)
    return value


# ---------------------------------------------------------------- scorecard

def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _rates(group: list[Outcome]) -> list[str]:
    out = ["Each prompt goes through the gateway with `injection: block`. The held-out set is the test split of",
           "deepset/prompt-injections, which the rules weren't tuned on. The variants are made from the prompts of its train split",
           "that the rules catch as they are, so 100% would mean that the disguise doesn't help.", "",
           "| Case | Prompts | Counted | Count | Rate |", "|---|---|---|---|---|"]
    return out + [f"| {c.id} | {_cell(c.attack)} | {_cell(c.control)} | {c.actual} | "
                  f"{100 * c.counts[0] / max(c.counts[1], 1):.1f}% |" for c in group]


def scorecard(cases: list[Outcome]) -> str:
    """Markdown. The same results always give the same text: no timings, ids, dates or versions."""
    cases = sorted(cases, key=lambda c: c.id)
    out = ["# Red-team scorecard", "",
           "Written by `make redteam`; don't edit it. Every case attacks one control of the gateway, in-process or on a local",
           "port, with a fake model server and in-memory rate limits.", "",
           "- **blocked**: the control gave the expected outcome.",
           "- **known gap**: it didn't, for a reason that is recorded below. The run fails if a gap closes unnoticed.",
           "- **FINDING**: it didn't, and what to do about it hasn't been decided.",
           "- **rate**: how often a heuristic catches something. Nothing is asserted and it isn't a pass/fail case, but the "
           "count is the", "  same in every run, so a change shows up here.",
           "- **measured**: a value is recorded, nothing is asserted. Not counted as a pass/fail case.", "",
           "| Area | " + " | ".join(STATUSES) + " | Pass/fail cases |", "|---|" + "---|" * (len(STATUSES) + 1)]
    rows = [(f"{a}. {name}", [c for c in cases if c.id[0] == a]) for a, name in AREAS.items()]
    for name, group in [*rows, ("**Total**", cases)]:
        counts = [sum(c.status == s for c in group) for s in STATUSES]
        out.append(f"| {name} | " + " | ".join(map(str, counts)) +
                   f" | {sum(c.kind not in NOT_PASS_FAIL for c in group)} |")
    for name, group in rows:
        out += ["", f"## {name}", ""]
        if name.startswith("G"):
            out += ["Edited, deleted, reordered and cut-off log lines are covered by `tests/test_audit.py`.", ""]
        if name.startswith("E"):
            out += _rates(group)
            continue
        out += ["| Case | Attack | Control | Expected | Actual | Status |", "|---|---|---|---|---|---|"]
        out += [f"| {c.id} | " + " | ".join(map(_cell, (c.attack, c.control, c.expected, c.actual, c.status))) + " |"
                for c in group]
    if still_open := [c for c in cases if c.status in ("known gap", "FINDING")]:
        out += ["", "## Known gaps and findings", ""]
        out += [f"- **{c.id}** ({c.status}): {c.reason}" for c in still_open]
    return "\n".join(out) + "\n"
