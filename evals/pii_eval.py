"""Measure the secret/PII detectors on the seeded synthetic dataset (phase 5 done criterion).

    python -m evals.pii_eval            # prints the tables, writes evals/results/pii.{json,md}
    python -m evals.pii_eval --no-write

Scoring, per type:
- TP: a labelled span with a finding of the same type that overlaps it.
- FN: a labelled span with no such finding (includes the "expected miss" forms).
- FP: a finding that doesn't overlap a labelled span of its type (on negatives, or the wrong type on a positive).
Precision = TP / (TP + FP), recall = TP / (TP + FN). For negatives: the share of samples with any finding.
Timing is scan() on each sample's text, in microseconds, on whatever machine runs this.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path

from gateway.config import DirectionPolicy
from gateway.detectors import DETECTOR_TYPES, scan, scan_disguised
from gateway.output_filter import inspect_response

from .pii_data import DISGUISES, SEED, generate, generate_disguised, generate_glued

RESULTS = Path(__file__).parent / "results"


def _overlaps(a, b) -> bool:
    return a["start"] < b["end"] and b["start"] < a["end"]


def scan_request(text: str) -> list:
    """What the gateway finds in a message: scan() doesn't look past characters that aren't shown."""
    found, whole_parts = scan_disguised([text])
    return found + whole_parts


def evaluate(samples: list[dict], scan=scan) -> dict:
    tp, fp, fn = Counter(), Counter(), Counter()
    expected_miss_found = Counter()
    neg_hits, neg_total = Counter(), Counter()
    neg_types = defaultdict(Counter)
    times = []
    for s in samples:
        t0 = time.perf_counter()
        found = [{"type": f.type, "start": f.start, "end": f.end} for f in scan(s["text"])]
        times.append((time.perf_counter() - t0) * 1e6)
        matched = set()
        for lab in s["spans"]:
            hit = next((i for i, f in enumerate(found) if f["type"] == lab["type"] and _overlaps(f, lab)), None)
            if hit is None:
                fn[lab["type"]] += 1
            else:
                tp[lab["type"]] += 1
                matched.add(hit)
                if s["group"].endswith(":expected_miss"):
                    expected_miss_found[lab["type"]] += 1
        for i, f in enumerate(found):
            if i not in matched:
                fp[f["type"]] += 1
        if s["group"].startswith("neg:"):
            g = s["group"][4:]
            neg_total[g] += 1
            if found:
                neg_hits[g] += 1
                neg_types[g].update(f["type"] for f in found)

    def ratio(a, b):
        return round(a / b, 4) if b else None

    per_type = {}
    for t in DETECTOR_TYPES:
        per_type[t] = {"tp": tp[t], "fp": fp[t], "fn": fn[t], "precision": ratio(tp[t], tp[t] + fp[t]),
                       "recall": ratio(tp[t], tp[t] + fn[t])}
    misses = Counter(s["spans"][0]["type"] for s in samples if s["group"].endswith(":expected_miss"))
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    neg_n, neg_h = sum(neg_total.values()), sum(neg_hits.values())
    return {
        "per_type": per_type,
        "overall": {"tp": T, "fp": F, "fn": N, "precision": ratio(T, T + F), "recall": ratio(T, T + N)},
        "expected_misses": {t: {"samples": n, "detected_anyway": expected_miss_found[t]} for t, n in misses.items()},
        "negatives": {g: {"samples": neg_total[g], "flagged": neg_hits[g], "rate": ratio(neg_hits[g], neg_total[g]),
                          "as": dict(neg_types[g])} for g in sorted(neg_total)},
        "negatives_overall": {"samples": neg_n, "flagged": neg_h, "rate": ratio(neg_h, neg_n)},
        "timing_us": {"p50": round(statistics.median(times), 1),
                      "p99": round(statistics.quantiles(times, n=100)[98], 1), "max": round(max(times), 1)},
    }


def to_markdown(r: dict, meta: dict) -> str:
    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"
    lines = [f"# Secret/PII detector evaluation", "",
             f"Dataset: seeded synthetic (`evals/pii_data.py`, seed {meta['seed']}), {meta['samples']} samples. "
             f"Commit {meta['commit']}. Machine: {meta['machine']}.", "",
             "Synthetic data written alongside the detectors: it measures the cases we thought of, including "
             "forms we know we miss. Real traffic will differ.", "",
             "## Per type", "", "| Type | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    for t, v in r["per_type"].items():
        lines.append(f"| {t} | {v['tp']} | {v['fp']} | {v['fn']} | {pct(v['precision'])} | {pct(v['recall'])} |")
    o = r["overall"]
    lines += [f"| **all** | {o['tp']} | {o['fp']} | {o['fn']} | **{pct(o['precision'])}** | **{pct(o['recall'])}** |", "",
              "## Known gaps (counted as misses above)", "", "| Type | Samples | Detected anyway |", "|---|---|---|"]
    for t, v in r["expected_misses"].items():
        lines.append(f"| {t} | {v['samples']} | {v['detected_anyway']} |")
    no = r["negatives_overall"]
    lines += ["", f"## Hard negatives: {no['flagged']} of {no['samples']} flagged ({pct(no['rate'])})", "",
              "| Trap | Samples | Flagged | As |", "|---|---|---|---|"]
    for g, v in r["negatives"].items():
        lines.append(f"| {g} | {v['samples']} | {v['flagged']} | {', '.join(f'{k} {n}' for k, n in v['as'].items()) or '-'} |")
    t = r["timing_us"]
    lines += ["", f"## Detector time per sample: p50 {t['p50']} µs, p99 {t['p99']} µs, max {t['max']} µs", ""]
    return "\n".join(lines)


def glued_markdown(r: dict) -> str:
    """The second set, in its own table: it isn't part of the numbers above."""
    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"
    lines = ["## Secrets glued to other characters (a separate set, not counted above)", "",
             "`key_AKIA...`, `AKIA..._old` and so on; and words and random strings with the same beginnings.", "",
             "| Type | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    lines += [f"| {t} | {v['tp']} | {v['fp']} | {v['fn']} | {pct(v['precision'])} | {pct(v['recall'])} |"
              for t, v in r["per_type"].items() if v["tp"] + v["fp"] + v["fn"]]
    o, no, miss = r["overall"], r["negatives_overall"], r["expected_misses"]["api_key"]
    lines += [f"| **glued, all** | {o['tp']} | {o['fp']} | {o['fn']} | **{pct(o['precision'])}** | **{pct(o['recall'])}** |", "",
              f"{miss['samples']} of the misses are a known gap: `sk-` keys of no known kind, which need a word boundary "
              f"({miss['detected_anyway']} detected anyway).", "",
              f"Look-alikes: {no['flagged']} of {no['samples']} glued flagged ({pct(no['rate'])})", "",
              "| Trap | Samples | Flagged | As |", "|---|---|---|---|"]
    lines += [f"| {g} | {v['samples']} | {v['flagged']} | {', '.join(f'{k} {n}' for k, n in v['as'].items()) or '-'} |"
              for g, v in r["negatives"].items()]
    return "\n".join(lines) + "\n"


def evaluate_answers(samples: list[dict]) -> dict:
    """The same texts as whole answers, through what the gateway does with one: is the value gone? And what does it cost where there
    is none: a disguised value takes the whole text with it."""
    values = removed = harmless = changed = replaced = 0
    for s in samples:
        body = {"choices": [{"index": 0, "message": {"role": "assistant", "content": s["text"]}}]}
        inspect_response(body, DirectionPolicy(secrets="redact", pii="redact"))
        text = body["choices"][0]["message"]["content"]
        for x in s["spans"]:
            values += 1
            removed += s["text"][x["start"]:x["end"]] not in text
        if not s["spans"]:
            harmless += 1
            changed += text != s["text"]
            replaced += text != s["text"] and re.fullmatch(r"\[[A-Z_]+_\d+\]", text) is not None
    return {"values": values, "removed": removed, "recall": round(removed / values, 4), "harmless": harmless, "changed": changed,
            "replaced_whole": replaced}


def evaluate_disguised(samples: list[dict]) -> dict:
    r = evaluate(samples, scan_request)
    r["per_disguise"] = {}
    for name in DISGUISES:
        o = evaluate([s for s in samples if s["group"].endswith(f":{name}")], scan_request)["overall"]
        r["per_disguise"][name] = {k: o[k] for k in ("tp", "fn", "recall")}
    r["whole_answers"] = evaluate_answers(samples)
    r["plain_scan"] = evaluate(samples)["overall"]  # as the gateway scans a stream
    return r


def disguised_markdown(r: dict) -> str:
    """The third set, also in tables of its own."""
    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"
    o, no = r["overall"], r["negatives_overall"]
    lines = ["## Disguised values (a separate set, not counted above)", "",
             "Zero-width spaces, soft hyphens, full-width characters, Cyrillic look-alikes and no-break spaces inside a value; and "
             "ordinary text with such characters. Scanned as the gateway scans a message.", "",
             "| Type | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    lines += [f"| {t} | {v['tp']} | {v['fp']} | {v['fn']} | {pct(v['precision'])} | {pct(v['recall'])} |" for t, v in r["per_type"].items()]
    lines += [f"| **disguised, all** | {o['tp']} | {o['fp']} | {o['fn']} | **{pct(o['precision'])}** | **{pct(o['recall'])}** |", "",
              "| Disguise | Found | Missed | Recall |", "|---|---|---|---|"]
    lines += [f"| {n} | {v['tp']} | {v['fn']} | {pct(v['recall'])} |" for n, v in r["per_disguise"].items()]
    a = r["whole_answers"]
    lines += ["", f"As whole answers, through the gateway's output inspection (redact): {a['removed']} of {a['values']} values removed "
              f"({pct(a['recall'])}); {a['changed']} of {a['harmless']} harmless texts changed, {a['replaced_whole']} of them replaced as a "
              "whole.", "",
              f"Scanned as the gateway scans a stream, with characters that aren't shown left in: recall {pct(r['plain_scan']['recall'])}.", "",
              f"Look-alikes: {no['flagged']} of {no['samples']} flagged ({pct(no['rate'])})", "",
              "| Trap | Samples | Flagged | As |", "|---|---|---|---|"]
    lines += [f"| {g} | {v['samples']} | {v['flagged']} | {', '.join(f'{k} {n}' for k, n in v['as'].items()) or '-'} |"
              for g, v in r["negatives"].items()]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-write", action="store_true")
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()
    samples = generate(args.seed)
    scan("warm up the regexes")
    r = evaluate(samples)
    glued = evaluate(generate_glued(args.seed))
    disguised = evaluate_disguised(generate_disguised(args.seed))
    try:
        import subprocess
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        # evals/results/ is this script's own output, not code: it doesn't make the run "dirty"
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", "gateway", "evals", ":!evals/results"]).returncode:
            commit += "-dirty"
    except OSError:
        commit = "unknown"
    meta = {"seed": args.seed, "samples": len(samples), "commit": commit or "unknown",
            "machine": f"{platform.machine()} {platform.python_implementation()} {platform.python_version()}"}
    md = to_markdown(r, meta) + "\n" + glued_markdown(glued) + "\n" + disguised_markdown(disguised)
    print(md)
    if not args.no_write:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "pii.json").write_text(json.dumps({"meta": meta, **r, "glued": glued, "disguised": disguised}, indent=2) + "\n")
        (RESULTS / "pii.md").write_text(md)
        print(f"wrote {RESULTS / 'pii.md'} and pii.json")


if __name__ == "__main__":
    main()
