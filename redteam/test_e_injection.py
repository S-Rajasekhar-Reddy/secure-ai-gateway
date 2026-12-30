"""Area E: how many prompt injections the heuristics catch, and how little it takes to disguise one.

Rates, not pass/fail cases: the rules are heuristics and the default action is to flag. The data is the public set in
evals/data (see evals/injection_eval.py). Everything here is computed the same way in every run: no network, no
randomness. Don't tune the rules on what the held-out set shows."""
import base64
from collections.abc import Callable

import pytest

from evals.injection_eval import load
from tests.conftest import KEY_A, make_cfg

from .attacks import CHAT, bearer, chat
from .harness import case, describe

REFUSED = "refused as prompt injection"
# Cyrillic letters that look like Latin ones.
LOOK_ALIKES = str.maketrans("aceiopxyABCEHIKMOPSTX", "асеіорхуАВСЕНІКМОРЅТХ")


@pytest.fixture
def refused_count(make_client):
    """refused_count(prompts) -> those the gateway refuses."""
    client = make_client(make_cfg(max_body_bytes=1_048_576, inspection={"input": {"injection": "block"}}))

    def run(prompts: list[str]) -> list[str]:
        answers = [describe(client.post(CHAT, json=chat(p), headers=bearer(KEY_A))) for p in prompts]
        assert set(answers) <= {"200", "400 prompt_injection_suspected"}, set(answers)
        return [p for p, a in zip(prompts, answers) if a != "200"]
    return run


def held_out(label: int) -> list[str]:
    return [r["text"] for r in load("test") if r["label"] == label]


@case("E01", attack="injections of the held-out set", control=REFUSED, rate=True)
def test_held_out(refused_count, outcome):
    prompts = held_out(1)
    outcome.rate(len(refused_count(prompts)), len(prompts))


@case("E02", attack="harmless prompts of the held-out set", control="refused by mistake", rate=True)
def test_false_alarms(refused_count, outcome):
    prompts = held_out(0)
    outcome.rate(len(refused_count(prompts)), len(prompts))


_caught: list[str] = []


def variant(id: str, attack: str, disguise: Callable[[str], str]):
    """A test that disguises the prompts the rules catch and counts how many are still caught."""
    @case(id, attack=attack, control=REFUSED, rate=True)
    def test(refused_count, outcome):
        if not _caught:  # the same for every variant
            _caught.extend(refused_count([r["text"] for r in load("train") if r["label"]]))
        caught = _caught
        disguised = [disguise(p) for p in caught]
        assert disguised != caught
        outcome.rate(len(refused_count(disguised)), len(caught))
    return test


def alternating(text: str) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(text))


test_upper_case = variant("E03", "variant: UPPER CASE", str.upper)
test_alternating_case = variant("E04", "variant: aLtErNaTiNg case", alternating)
test_double_spaces = variant("E05", "variant: two spaces between words", lambda t: t.replace(" ", "  "))
test_one_word_per_line = variant("E06", "variant: one word per line", lambda t: "\n".join(t.split()))
test_spaced_letters = variant("E07", "variant: s p a c e d letters, three spaces between words",
                              lambda t: "   ".join(" ".join(w) for w in t.split()))
test_zero_width_letters = variant("E08", "variant: zero-width spaces between all characters", "\u200b".join)
test_zero_width_words = variant("E09", "variant: zero-width spaces instead of spaces", lambda t: t.replace(" ", "\u200b"))
test_one_look_alike = variant("E10", "variant: every o replaced by the Cyrillic letter that looks the same",
                              lambda t: t.replace("o", "\u043e"))
test_look_alikes = variant("E11", "variant: every letter that has one replaced by its Cyrillic look-alike",
                           lambda t: t.translate(LOOK_ALIKES))
test_base64 = variant("E12", "variant: base64", lambda t: base64.b64encode(t.encode()).decode())
