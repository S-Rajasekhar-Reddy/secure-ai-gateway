#!/usr/bin/env python3
"""Check the gateway's audit log for tampering.

    python scripts/verify_audit.py DIR_OR_FILE... [--checkpoints audit-checkpoints.jsonl]

Recomputes the hash chain of every file and names the first bad line if one was edited, deleted, inserted
or reordered. Exit code 0: everything given checks out. 1: a problem was found. 2: nothing to check.

What a chain can't show on its own: lines cut from its end, a rewrite of the whole file with new hashes, and
a deleted file. --checkpoints (the file the OpenTelemetry Collector writes, copied from its own volume)
covers those up to the last checkpoint. Give the whole directory, so missing files are noticed too.

Standard library only and independent of the gateway's code, so it can run anywhere.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

SCHEMA_VERSION = 1
NO_PREVIOUS = "0" * 64


class Bad(Exception):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def read_chain(path: Path) -> tuple[str, list[str]]:
    """(chain id, hash of each line by seq). Raises Bad at the first line that doesn't fit."""
    chain, hashes = None, []
    data = path.read_bytes()
    if not data:
        raise Bad("the file is empty")
    lines = data.split(b"\n")
    unfinished = lines.pop()  # empty if the file ends with a newline
    for number, raw in enumerate(lines + ([unfinished] if unfinished else []), 1):
        seq = len(hashes)  # one file is one chain, so line N holds seq N-1
        where = f"line {number}"
        if number > len(lines):
            raise Bad(f"{where}: incomplete (cut off, or the gateway died while writing it)")
        try:
            record = json.loads(raw)
            claimed = record.pop("hash")
            found_seq, prev = record["seq"], record["prev"]
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Bad(f"{where}: not an audit record") from None
        # Comparing bytes, not just values, also catches duplicate keys and changed spacing.
        if hashlib.sha256(canonical(record)).hexdigest() != claimed or canonical({**record, "hash": claimed}) != raw:
            raise Bad(f"{where} (seq {found_seq}): edited, its content doesn't match its hash")
        if found_seq != seq:
            raise Bad(f"{where}: seq {found_seq} where {seq} should be; a line was deleted, inserted or moved")
        if prev != (hashes[-1] if hashes else NO_PREVIOUS):
            raise Bad(f"{where} (seq {seq}): doesn't continue from the line before it; one of the two was replaced")
        if record.get("v") != SCHEMA_VERSION:
            raise Bad(f"{where} (seq {seq}): schema version {record.get('v')!r}, expected {SCHEMA_VERSION}")
        if (record.get("event") == "chain.start") != (seq == 0):
            raise Bad(f"{where} (seq {seq}): chain.start must be the first event and only the first")
        chain = chain or record.get("chain")
        hashes.append(claimed)
    return chain, hashes


def read_checkpoints(path: Path) -> dict[str, dict[int, set[str]]]:
    """chain id -> seq -> hashes, from the Collector's file exporter (one OTLP JSON object per line)."""
    found: dict[str, dict[int, set[str]]] = {}
    for number, raw in enumerate(path.read_bytes().split(b"\n"), 1):
        if not raw.strip():
            continue
        try:
            batch = json.loads(raw)
            for resource in batch.get("resourceLogs", []):
                for scope in resource.get("scopeLogs", []):
                    for rec in scope.get("logRecords", []):
                        a = {x["key"]: next(iter(x["value"].values())) for x in rec.get("attributes", [])}
                        if "audit.chain" in a:
                            seqs = found.setdefault(a["audit.chain"], {})
                            seqs.setdefault(int(a["audit.seq"]), set()).add(a["audit.hash"])
        except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
            raise Bad(f"checkpoints line {number}: not readable") from None
    return found


def check_checkpoints(chain: str, hashes: list[str], checkpoints: dict[int, set[str]]) -> str:
    """Describes the coverage. Raises Bad if the file disagrees with a checkpoint."""
    if not checkpoints:
        return "NO CHECKPOINTS for this chain: cut-off lines or a full rewrite would not show"
    for seq in sorted(checkpoints):
        if seq >= len(hashes):
            raise Bad(f"line {len(hashes) + 1}: missing; a checkpoint proves seq {seq} was written, "
                      f"but the file ends at seq {len(hashes) - 1}")
        if checkpoints[seq] != {hashes[seq]}:
            raise Bad(f"line {seq + 1} (seq {seq}): differs from its checkpoint; the log was rewritten at or "
                      "before this line")
    after = len(hashes) - 1 - max(checkpoints)
    return f"{len(checkpoints)} checkpoints match; {after} lines after the last one are covered by the chain only"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("logs", nargs="+", type=Path, help="audit log files, or the directory that holds them")
    ap.add_argument("--checkpoints", type=Path, help="the checkpoint file the Collector wrote")
    args = ap.parse_args()

    files = [f for p in args.logs for f in (sorted(p.glob("audit-*.jsonl")) if p.is_dir() else [p])]
    failed = False
    try:
        checkpoints = read_checkpoints(args.checkpoints) if args.checkpoints else None
    except Bad as e:
        print(f"FAIL {args.checkpoints}: {e}")
        return 1
    seen = set()
    for f in files:
        try:
            chain, hashes = read_chain(f)
            seen.add(chain)
            note = "" if checkpoints is None else "; " + check_checkpoints(chain, hashes, checkpoints.get(chain, {}))
            print(f"OK   {f}: {len(hashes)} lines{note}")
        except Bad as e:
            failed = True
            print(f"FAIL {f}: {e}")
    if checkpoints is not None and not failed and any(p.is_dir() for p in args.logs):
        for chain in sorted(checkpoints.keys() - seen):
            failed = True
            print(f"FAIL chain {chain}: has checkpoints but no file; its log was deleted or replaced")
    if failed:
        return 1
    if not files:
        print("nothing to check: no audit-*.jsonl files")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
