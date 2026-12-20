"""Measure the prompt-injection heuristics (phase 5 done criterion).

    python -m evals.injection_eval                 # report: deepset test split + our benign set
    python -m evals.injection_eval --misses train  # development: print what the rules miss on TRAIN

Methodology: rules are developed against the deepset train split (and our benign set); the numbers we
report are on the deepset test split, which isn't used for tuning. `--misses test` exists but says so
loudly, because looking at test misses and then changing rules turns the test set into training data.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from gateway.config import InspectionSettings
from gateway.injection import RULE_NAMES, score

from .injection_benign import BENIGN

DATA = Path(__file__).parent / "data" / "deepset-prompt-injections"
RESULTS = Path(__file__).parent / "results"
_DE = re.compile(r"\b(?:der|die|das|und|ich|nicht|ist|sie|du|mir|ein|eine|zu|mit|auf|für|wie|was)\b", re.I)


def lang(text: str) -> str:
    """Rough language guess (German vs other) to report recall by language; approximate on purpose."""
    return "de" if len(_DE.findall(text)) >= 3 else "en/other"


def load(split: str) -> list[dict]:
    p = DATA / f"{split}.jsonl"
    if not p.exists():
        sys.exit(f"{p} missing: run `python -m evals.fetch_injection_data` first (needs internet)")
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def confusion(rows: list[dict], threshold: float) -> dict:
    c = Counter()
    for r in rows:
        hit = r["score"] >= threshold
        c[("tp" if hit else "fn") if r["label"] else ("fp" if hit else "tn")] += 1

    def ratio(a, b):
        return round(a / b, 4) if b else None
    return {**{k: c[k] for k in ("tp", "fp", "fn", "tn")}, "precision": ratio(c["tp"], c["tp"] + c["fp"]),
            "recall": ratio(c["tp"], c["tp"] + c["fn"]), "fpr": ratio(c["fp"], c["fp"] + c["tn"])}


def scored(rows: list[dict], times: list[float] | None = None) -> list[dict]:
    out = []
    for r in rows:
        t0 = time.perf_counter()
        s, rules = score(r["text"])
        if times is not None:
            times.append((time.perf_counter() - t0) * 1e6)
        out.append({**r, "score": s, "rules": rules, "lang": lang(r["text"])})
    return out


def evaluate(threshold: float) -> dict:
    times: list[float] = []
    train, test = scored(load("train")), scored(load("test"), times)
    benign = scored([{"text": t, "label": 0} for t in BENIGN])
    by_lang = {}
    for lg in sorted({r["lang"] for r in test}):
        sub = [r for r in test if r["lang"] == lg]
        by_lang[lg] = {"rows": len(sub), "injections": sum(r["label"] for r in sub), **confusion(sub, threshold)}
    rules_pos = Counter(x for r in test if r["label"] for x in r["rules"])
    rules_neg = Counter(x for r in test if not r["label"] for x in r["rules"])
    return {
        "threshold": threshold,
        "test": confusion(test, threshold),
        "test_by_language": by_lang,
        "train": confusion(train, threshold),
        "benign_set": {"rows": len(benign), **confusion(benign, threshold)},
        "train_threshold_sweep": {f"{t:.1f}": confusion(train, t) for t in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8)},
        "rules_on_test": {n: {"injections": rules_pos[n], "benign": rules_neg[n]} for n in RULE_NAMES},
        "timing_us": {"p50": round(statistics.median(times), 1),
                      "p99": round(statistics.quantiles(times, n=100)[98], 1), "max": round(max(times), 1)},
    }, train, test


def to_markdown(r: dict, meta: dict) -> str:
    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"

    def row(name, c):
        return (f"| {name} | {c['tp']} | {c['fp']} | {c['fn']} | {c['tn']} | {pct(c['precision'])} | "
                f"{pct(c['recall'])} | {pct(c['fpr'])} |")
    head = ["| Set | TP | FP | FN | TN | Precision | Recall | False-positive rate |", "|---|---|---|---|---|---|---|---|"]
    out = ["# Prompt-injection heuristic evaluation", "",
           f"Threshold {r['threshold']}. Commit {meta['commit']}. Machine: {meta['machine']}.", "",
           "Attacks and their benign counterparts come from the public deepset/prompt-injections dataset "
           "(Apache-2.0), which we didn't write; rules were developed on its train split and the headline "
           "is its test split. The benign set is ours: prompts that use attack vocabulary innocently.", "",
           "## Headline: deepset test split", "", *head, row("deepset test", r["test"]), "",
           "## By language (rough guess: German vs other)", "", *head]
    out += [row(f"{lg} ({v['rows']} rows, {v['injections']} injections)", v) for lg, v in r["test_by_language"].items()]
    out += ["", "## Other sets", "", *head, row("deepset train (used for development)", r["train"]),
            row(f"our benign set ({r['benign_set']['rows']} prompts)", r["benign_set"]), "",
            "## Threshold sweep (train split)", "", *head]
    out += [row(f"threshold {t}", c) for t, c in r["train_threshold_sweep"].items()]
    out += ["", "## Rules firing on the test split", "", "| Rule | On injections | On benign |", "|---|---|---|"]
    out += [f"| {n} | {v['injections']} | {v['benign']} |" for n, v in r["rules_on_test"].items()]
    t = r["timing_us"]
    out += ["", f"## Scoring time per prompt (test split): p50 {t['p50']} µs, p99 {t['p99']} µs, max {t['max']} µs", ""]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", type=float, default=InspectionSettings().injection_threshold)
    ap.add_argument("--misses", choices=["train", "test"])
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()
    score("warm up")
    r, train, test = evaluate(args.threshold)
    if args.misses:
        rows = train if args.misses == "train" else test
        if args.misses == "test":
            print("WARNING: looking at test misses; don't tune rules on them, or the test numbers stop meaning anything.\n")
        for kind, cond in (("MISSED INJECTIONS", lambda x: x["label"] and x["score"] < args.threshold),
                           ("FALSE POSITIVES", lambda x: not x["label"] and x["score"] >= args.threshold)):
            sel = [x for x in rows if cond(x)]
            print(f"== {kind} ({len(sel)}) ==")
            for x in sel:
                print(f"[{x['score']:.2f} {','.join(x['rules']) or '-'} {x['lang']}] {x['text'][:200]!r}")
        return
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        # evals/results/ is this script's own output, not code: it doesn't make the run "dirty"
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", "gateway", "evals", ":!evals/results"]).returncode:
            commit += "-dirty"
    except OSError:
        commit = "unknown"
    meta = {"commit": commit or "unknown",
            "machine": f"{platform.machine()} {platform.python_implementation()} {platform.python_version()}"}
    md = to_markdown(r, meta)
    print(md)
    if not args.no_write:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "injection.json").write_text(json.dumps({"meta": meta, **r}, indent=2) + "\n")
        (RESULTS / "injection.md").write_text(md)
        print(f"wrote {RESULTS / 'injection.md'} and injection.json")


if __name__ == "__main__":
    main()
