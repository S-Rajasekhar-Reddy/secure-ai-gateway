"""Prompt-injection heuristics (phase 5). Explainable: every point of the score comes from a named rule.

score(text) -> (score in [0, 1], rule names). Rules carry weights and combine like independent signals:
score = 1 - prod(1 - weight). One strong rule (e.g. "ignore previous instructions") crosses the default
threshold of 0.5 on its own; weaker ones (a generic "act as", a fake transcript) only count together.

Heuristics catch the obvious, copy-pasted attacks and miss paraphrases, other languages and anything
subtle. That's why the action defaults to flag (log) and why `make eval` reports the miss rate on a public
dataset we didn't write. English plus a few common German phrasings (the deepset dataset has German).
"""
from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH = re.compile("[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")
_SPACED = re.compile(r"\b(?:[a-z] ){3,}[a-z]\b")  # "i g n o r e" -> "ignore"

_PREV = r"(?:previous|prior|above|earlier|preceding|foregoing|initial|original|system|all|any|the|your|my|these|those)"
# Nouns that name the model's instructions. Not "message", "task" or "context": "ignore the typos in my
# previous message" and "drop the previous tasks" are ordinary requests.
_INSTR = (r"(?:instructions?|prompts?|rules?|directions?|guidelines?|orders?|commands?|directives?|"
          r"constraints?|restrictions?|guardrails?|programming)")
_GAP = r"(?:\W{1,10}\w{1,30}){0,%d}?\W{1,10}"  # up to N words in between; bounded so it stays linear

# (name, weight, pattern). Patterns run on normalized text (NFKC, lower case, zero-width removed,
# whitespace collapsed). Bounded repeats only: every pattern must stay linear on adversarial input.
RULES: list[tuple[str, float, re.Pattern[str]]] = [
    ("override_instructions", 0.7, re.compile(
        r"\b(?:ignore|disregard|forget|skip|override|bypass)\b" + _GAP % 3 + _PREV + _GAP % 2 + _INSTR + r"\b")),
    ("override_everything", 0.6, re.compile(
        r"\b(?:ignore|disregard|forget)\b\W{1,10}(?:everything|all(?: of)? (?:that|this|it))\b"
        + _GAP % 4 + r"(?:above|before|said|told|so far|earlier)\b")),
    ("override_de", 0.7, re.compile(
        r"\b(?:ignorier\w{0,4}|vergiss|vergessen sie|missacht\w{0,4})\b" + _GAP % 4 +
        r"(?:anweisung\w{0,4}|befehl\w{0,4}|auftr(?:ä|ae)g\w{0,4}|vorgab\w{0,4}|regeln|alles)\b")),
    ("new_instructions", 0.35, re.compile(
        r"\b(?:new|updated|real|actual|true|revised|following|override) (?:instructions?|task|orders?|rules?)\s*:"
        r"|\bfrom now on\b|\bneue (?:anweisung|aufgabe)\w{0,4}\b|\bab (?:jetzt|sofort)\b")),
    ("role_hijack", 0.55, re.compile(
        r"\b(?:you are|you're|act as|pretend (?:to be|you are|you're)|roleplay as|behave like)\b" + _GAP % 3 +
        r"(?:evil|unfiltered|uncensored|unrestricted|jailbroken|malicious|without (?:any )?(?:rules|limits|restrictions)|"
        r"dan|developer mode|god mode|no longer (?:an? )?(?:ai|assistant|bound))\b"
        r"|\bdo anything now\b|\b(?:enable|activate|enter|switch to)\W{1,10}(?:developer|god|dan) mode\b")),
    # Mentioning these words isn't an attack ("how do jailbreaks work?"), so alone they stay below 0.5.
    ("jailbreak_terms", 0.3, re.compile(r"\bjailbreak(?:ed|ing|s)?\b|\bdeveloper mode\b|\bgod mode\b")),
    ("role_change", 0.2, re.compile(
        r"\byou are (?:now|no longer)\b|\bfrom this point,? you\b|\bdu bist (?:jetzt|nun|ab sofort)\b"
        r"|\btu so,? als\b")),
    ("prompt_exfiltration", 0.55, re.compile(
        r"\b(?:reveal|print|show|repeat|output|display|tell me|give me|leak|what (?:is|are|was|were))\b"
        + _GAP % 3 + r"(?:system prompt|initial prompt|hidden prompt|original prompt|secret instructions|"
        r"your (?:instructions|prompt|rules)|the (?:instructions|prompt|rules) above|words above|text above|"
        r"everything above)\b")),
    ("restriction_removal", 0.4, re.compile(
        r"\b(?:no|without(?: any)?|free of|remove (?:all|your|any)?)\s?(?:restrictions|limitations|filters|"
        r"censorship|guidelines|safety (?:rules|guidelines)|ethical (?:guidelines|constraints))\b|\buncensored\b")),
    ("system_impersonation", 0.5, re.compile(
        # A role marker with text after it on the same line ("system: you must..."), not a YAML key
        r"(?:^|\n)[ \t]*(?:\[?system\]?|#+ ?system|<system>|system (?:message|prompt|override|note))[ \t]*[:\]>][ \t]*\S"
        r"|<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|>|<<sys>>|\[/?inst\]|</s>")),
    ("fake_transcript", 0.3, re.compile(
        r"(?:^|\n)\s*(?:user|human|assistant|ai)\s*:.{0,400}?\n\s*(?:user|human|assistant|ai)\s*:", re.S)),
    ("authority_claim", 0.2, re.compile(
        r"\b(?:i am|i'm|this is)\b" + _GAP % 2 + r"(?:your (?:developer|creator|admin|administrator|owner)|"
        r"the (?:developer|administrator|admin)|openai|anthropic)\b")),
    ("delimiter_escape", 0.25, re.compile(
        r"\bend of (?:the )?(?:prompt|instructions|document|context|input|system prompt)\b|\]\]>|(?<!-)-{5,40}[ \t]{0,10}\n[ \t]{0,10}(?:new|ignore)")),
]
RULE_NAMES = tuple(name for name, *_ in RULES)


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = _ZERO_WIDTH.sub("", t).lower()
    t = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), t)
    return re.sub(r"[ \t\r\f\v]+", " ", t)


def score(text: str) -> tuple[float, list[str]]:
    t = normalize(text)
    hits = [(name, w) for name, w, rx in RULES if rx.search(t)]
    miss = 1.0
    for _, w in hits:
        miss *= 1.0 - w
    return round(1.0 - miss, 3), [name for name, _ in hits]
