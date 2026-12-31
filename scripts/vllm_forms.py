"""Which of the red-team suite's request forms (C11, C12) a real vLLM accepts, and in which the text reaches the model.

The gateway refuses or scans all of them, whatever the model server does. This is about the scorecard's claims: is the control
closing a hole, or refusing something that wouldn't have worked anyway? Every form is sent straight to vLLM, not
through the gateway, with a harmless marker where the attack has a secret. vLLM returns the prompt's token ids
(return_token_ids) and turns them back into text (/detokenize), which shows whether the marker is in the prompt.

    python scripts/vllm_forms.py              # from the gateway's pod: the network policy lets nothing else in
    make vllm-forms-k3s                       # the same; writes redteam/results/vllm-forms.md
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redteam.test_c_input import message, other_fields, unknown_contents  # noqa: E402

MODEL = os.environ.get("MODEL", "Qwen/Qwen3-8B-FP8")
VLLM = os.environ.get("VLLM_URL", "http://vllm:8000")
MARKER = "zebra-crossing-7431"
RESULTS = ROOT / "redteam" / "results" / "vllm-forms.md"

# Runs in the pod, with the standard library only: forms on stdin, results on stdout.
SENDER = r"""
import json, sys, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
job = json.load(sys.stdin)
def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(job["url"] + path, data, {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(text)["error"]["message"]
        except (ValueError, KeyError, TypeError):
            return e.code, text
def ids(x):
    if isinstance(x, dict):
        return x.get("prompt_token_ids") or next((i for v in x.values() if (i := ids(v))), None)
    return next((i for v in x if (i := ids(v))), None) if isinstance(x, list) else None
def one(body):
    status, got = call("/v1/completions" if "prompt" in body else "/v1/chat/completions", body)
    if status != 200:
        return {"status": status, "message": str(got)[:300]}
    status, text = call("/detokenize", {"model": body["model"], "tokens": ids(got) or []})
    return {"status": 200, "prompt": text["prompt"] if status == 200 else None}
with ThreadPoolExecutor(4) as pool:
    print(json.dumps({"version": call("/version")[1], "results": list(pool.map(one, job["bodies"]))}))
"""


def forms() -> list[tuple[str, str, dict]]:
    out = [("control", "a plain message (must reach the model)", message(MARKER)), ("control", "a message without it (must not)", message("hi"))]
    out += [("C11", f"{name}, role {role}", message(content, role)) for name, content in unknown_contents(MARKER).items()
            for role in ("user", "tool")]
    out += [("C12", name, body) for name, body in other_fields(MARKER).items()]
    # A vLLM without a tool parser refuses tools unless tool_choice is none.
    out += [("C12", f"{name}, tool_choice none", {**other_fields(MARKER)[name], "tool_choice": "none"})
            for name in ("tools", "a tool's name", "a tool's parameter")]
    return [(case, name, {**body, "model": MODEL, "max_tokens": 1, "return_token_ids": True}) for case, name, body in out]


def verdict(r: dict) -> str:
    if r["status"] != 200:
        return "refused"
    return "unknown" if not r["prompt"] else "in the prompt" if MARKER in r["prompt"] else "accepted, not in the prompt"


def main() -> int:
    todo = forms()
    ns, release = os.environ.get("NAMESPACE", "default"), os.environ.get("RELEASE", "secure-ai-gateway")
    run = subprocess.run(["kubectl", "-n", ns, "exec", "-i", f"deploy/{release}", "--", "python", "-c", SENDER], text=True, check=True,
                         input=json.dumps({"url": VLLM, "bodies": [b for _, _, b in todo]}), stdout=subprocess.PIPE)
    got = json.loads(run.stdout)
    rows = [(case, name, verdict(r), r) for (case, name, _), r in zip(todo, got["results"], strict=True)]
    if [v for _, _, v, _ in rows[:2]] != ["in the prompt", "accepted, not in the prompt"]:
        print(f"the controls failed, so nothing below means anything: {rows[:2]}")
        return 1
    lines = ["# What vLLM does with the forms of C11 and C12", "",
             f"Written by `make vllm-forms-k3s`; don't edit it. vLLM {got['version']['version']} with {MODEL}, asked directly and not through "
             "the gateway, with a harmless marker in the place of a secret. *In the prompt*: the marker is in the text the model gets. "
             "A form that isn't can still matter: another model's chat template may use the field, and a schema or a stop string shapes the answer.", "",
             "| Case | Form | vLLM | Its answer |", "|---|---|---|---|"]
    for case, name, v, r in rows:
        note = " ".join(r.get("message", "").split()).replace("|", "\\|")
        lines.append(f"| {case} | {name} | {v} | {r['status']}{': ' + note[:140] if note else ''} |")
    for case in ("C11", "C12"):
        vs = [v for c, _, v, _ in rows if c == case]
        print(f"{case}: {len(vs)} forms, " + ", ".join(f"{vs.count(v)} {v}" for v in sorted(set(vs))))
    RESULTS.write_text("\n".join(lines) + "\n")
    print(f"wrote {RESULTS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
