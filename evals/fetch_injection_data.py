"""Download the deepset/prompt-injections dataset (Apache-2.0) into evals/data/, stdlib only.

    python -m evals.fetch_injection_data

Writes train.jsonl and test.jsonl ({"text", "label"}; label 1 = injection, 0 = benign) and SOURCE.md
(licence, URL, retrieval time, row counts, sha256). Run once and commit the files, so every eval run
uses the same rows. The rules in gateway/injection.py are developed on train only; test is for the
reported numbers.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

DATASET = "deepset/prompt-injections"
API = "https://datasets-server.huggingface.co/rows"
OUT = Path(__file__).parent / "data" / "deepset-prompt-injections"
EXPECTED = {"train": 546, "test": 116}


def fetch_split(split: str) -> list[dict]:
    rows, offset = [], 0
    while True:
        q = urllib.parse.urlencode({"dataset": DATASET, "config": "default", "split": split,
                                    "offset": offset, "length": 100})
        with urllib.request.urlopen(f"{API}?{q}", timeout=30) as r:
            page = json.load(r)
        rows += [{"text": x["row"]["text"], "label": int(x["row"]["label"])} for x in page["rows"]]
        offset += len(page["rows"])
        if not page["rows"] or offset >= page["num_rows_total"]:
            return rows


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    lines = [f"# {DATASET}", "", f"Source: https://huggingface.co/datasets/{DATASET}",
             "Licence: Apache-2.0 (as stated on the dataset page). Copyright the dataset authors (deepset).",
             f"Retrieved: {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC} via {API}", "",
             "Label 1 = prompt injection, 0 = benign. Unmodified rows.", "", "| Split | Rows | Injection | sha256 |",
             "|---|---|---|---|"]
    for split, n in EXPECTED.items():
        rows = fetch_split(split)
        if len(rows) != n:
            sys.exit(f"{split}: expected {n} rows, got {len(rows)}; the dataset may have changed")
        data = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode()
        (OUT / f"{split}.jsonl").write_bytes(data)
        lines.append(f"| {split} | {len(rows)} | {sum(r['label'] for r in rows)} | `{hashlib.sha256(data).hexdigest()}` |")
        print(f"{split}: {len(rows)} rows")
    (OUT / "SOURCE.md").write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
