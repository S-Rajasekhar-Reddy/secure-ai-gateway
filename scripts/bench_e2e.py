"""What the gateway adds with a real model behind it: the same requests to P1's vLLM on k3s, directly and through the deployed gateway
(docs/design.md, phase 7, section 3b).

    python scripts/bench_e2e.py plan       # the runs and how long they take
    python scripts/bench_e2e.py check      # every setting for a few seconds with 32 clients, about 90 seconds; results go to a temporary folder
    python scripts/bench_e2e.py run        # all of them, over an hour; leave the machine alone meanwhile
    python scripts/bench_e2e.py summary    # tables from the raw files
    python scripts/bench_e2e.py run --set holdback    # streams with a holdback of 64, 128 and 256 characters, about 30 minutes

The load comes from a Job in the cluster (scripts/bench_e2e_load.py, in the gateway's own image), so no port-forward is measured.
Its label is in upstreamLockdown.allowPodSelectors, and the settings are tenants of their own; both are in values-local.yaml. Tracing,
the audit log and the rate limits are the gateway's, not a tenant's, so they are on in every setting.

A run that is already in the results is skipped, so an interrupted matrix can go on.
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

import bench_overhead as base

ROOT = base.ROOT
NAMESPACE, RELEASE = "default", "secure-ai-gateway"
MODEL = "Qwen/Qwen3-8B-FP8"
VLLM, GATEWAY = "http://vllm:8000", f"http://{RELEASE}:8080"
LABELS = {"app": "gateway-bench-e2e"}  # in values-local.yaml's upstreamLockdown.allowPodSelectors
TOKENS = 128
WARMUP_S, GAP_S, FIRST_WARMUP_S = 8, 2.5, 60
# setting: (title, tenant, what the probes get: a secret in the prompt, a request for logprobs)
SETTINGS = {"direct": ("Direct, no gateway", None, [200, 200]),
            "off": ("Inspection off", "bench-off", [200, 200]),
            "input": ("Input only", "bench-input", [400, 200]),
            "input-output": ("Input + output, as deployed", "bench-all", [400, 400]),
            "hold-64": ("Holdback 64", "bench-hold-64", [400, 400]),
            "hold-128": ("Holdback 128", "bench-hold-128", [400, 400]),
            "hold-256": ("Holdback 256 (default)", "bench-all", [400, 400])}
LEVELS = (1, 8, 32)
# Streams with input only aren't run: without output inspection a stream is passed on in the same way as with inspection off.
CELLS = {**{("whole", s): LEVELS for s in ("direct", "off", "input", "input-output")},
         **{("stream", s): LEVELS for s in ("direct", "off", "input-output")}}
HOLDBACK = {("stream", s): (1, 8) for s in ("direct", "hold-64", "hold-128", "hold-256")}
# set: (what is run, where the results go, the title of the summary)
SETS = {"main": (CELLS, ROOT / "bench/results/phase7/e2e", "End-to-end latency with vLLM"),
        "holdback": (HOLDBACK, ROOT / "bench/results/phase8/holdback", "The stream holdback: 64, 128 and 256 characters")}


def key(tenant: str) -> str:
    return f"sk-gw-{tenant}-local-only-do-not-use-in-shared-clusters"  # public, only its hash is in values-local.yaml


def body(prompt: str = base.PROMPT, **extra) -> dict:
    """Fixed work: temperature 0 and exactly TOKENS tokens. Without Qwen3's thinking, so that the first text is the answer's."""
    return {"model": MODEL, "max_tokens": TOKENS, "ignore_eos": True, "temperature": 0, "chat_template_kwargs": {"enable_thinking": False},
            "messages": [{"role": "system", "content": "You are a helpful assistant."}, {"role": "user", "content": prompt}], **extra}


def window(clients: int) -> int:
    return 80 if clients == 1 else 40


def duration(runs) -> float:
    return FIRST_WARMUP_S + sum(WARMUP_S + window(c) + GAP_S for _, _, c, _ in runs)


def target(setting: str) -> dict:
    tenant = SETTINGS[setting][1]
    return {"url": GATEWAY, "key": key(tenant)} if tenant else {"url": VLLM, "key": "none"}


def plan(runs, short: bool = False) -> dict:
    """What the pod gets."""
    def one(name, setting, kind, clients, warmup, seconds):
        return {"name": name, "kind": kind, "clients": clients, "warmup_s": warmup, "window_s": seconds, **target(setting)}
    probes = [body(base.SECRET, max_tokens=1), body(logprobs=True, max_tokens=1)]
    return {"body": body(), "health": [f"{VLLM}/health", f"{GATEWAY}/healthz"],
            "probes": [{"setting": s, **target(s), "bodies": probes, "want": want} for s, (_, _, want) in SETTINGS.items()
                       if s in {r[3] for r in runs}],
            "runs": [one("", "direct", "whole", 8, 0, 5 if short else FIRST_WARMUP_S)]
            + [one(base.name(*r), r[3], r[1], r[2], 3 if short else WARMUP_S, 5 if short else window(r[2])) for r in runs]}


# ---------------------------------------------------------------- the cluster

def kubectl(*args: str, stdin: str | None = None) -> str:
    r = subprocess.run(["kubectl", "-n", NAMESPACE, *args], input=stdin, capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise RuntimeError(f"kubectl {args[0]}: {r.stderr.strip()[:500]}")
    return r.stdout


def job(image: str, work: dict) -> dict:
    code = (ROOT / "scripts" / "bench_e2e_load.py").read_text()
    container = {"name": "load", "image": image, "imagePullPolicy": "Never", "command": ["python", "-u", "-c", code],
                 "env": [{"name": "PLAN", "value": json.dumps(work)}],
                 "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True}}
    pod = {"restartPolicy": "Never", "automountServiceAccountToken": False, "containers": [container],
           "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}}}
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"generateName": "gateway-bench-e2e-", "labels": LABELS},
            "spec": {"backoffLimit": 0, "ttlSecondsAfterFinished": 86400, "activeDeadlineSeconds": 7200,
                     "template": {"metadata": {"labels": LABELS}, "spec": pod}}}


def lines_of(job_name: str):
    """The pod's output, line by line, until it has ended. Reads it again from the start if the connection breaks."""
    seen, waited_since = 0, time.monotonic()
    while True:
        got = json.loads(kubectl("get", "pods", "-l", f"job-name={job_name}", "-o", "json"))["items"]
        phase = got[0]["status"]["phase"] if got else "Pending"
        if phase == "Pending":
            if time.monotonic() - waited_since > 120:
                raise RuntimeError(f"job {job_name}: its pod didn't start")
        else:
            waited_since = time.monotonic()
            p = subprocess.Popen(["kubectl", "-n", NAMESPACE, "logs", "-f", f"job/{job_name}"], stdout=subprocess.PIPE, text=True)
            for n, line in enumerate(p.stdout):
                if n >= seen:
                    seen = n + 1
                    yield line.rstrip("\n")
            p.wait()
            if phase in ("Succeeded", "Failed"):
                return
        time.sleep(1)


def deployed() -> dict:
    """What is running: the gateway, and vLLM with its settings."""
    gateway = json.loads(kubectl("get", "deploy", RELEASE, "-o", "json"))["spec"]["template"]["spec"]["containers"][0]
    vllm = json.loads(kubectl("get", "deploy", "vllm", "-o", "json"))["spec"]["template"]["spec"]["containers"][0]
    release = json.loads(base._out("helm", "-n", NAMESPACE, "list", "--filter", f"^{RELEASE}$", "-o", "json") or "[{}]")[0]
    return {"gateway_image": gateway["image"], "helm_revision": release.get("revision"), "vllm_image": vllm["image"], "vllm_args": vllm["args"]}


def pods() -> list[dict]:
    items = json.loads(subprocess.run(["kubectl", "get", "pods", "-A", "-o", "json"], capture_output=True, text=True, timeout=60).stdout)["items"]
    return [{"pod": f"{p['metadata']['namespace']}/{p['metadata']['name']}", "phase": p["status"]["phase"],
             "restarts": sum(c["restartCount"] for c in p["status"].get("containerStatuses", []))} for p in items]


GPU = ("clocks.sm", "power.draw", "temperature.gpu", "utilization.gpu")


def gpu() -> dict:
    out = base._out("nvidia-smi", f"--query-gpu={','.join(GPU)}", "--format=csv,noheader,nounits").split(",")
    return {k: float(v) for k, v in zip(GPU, out) if re.fullmatch(r"\s*[\d.]+\s*", v)}


def state() -> dict:
    return {**base.state(), "gpu": gpu(), "pods": pods()}


def gateway_pid() -> int:
    """The gateway's process: k3s runs on this machine, so it can be seen from here."""
    found = base._out("pgrep", "-f", "uvicorn gateway.app:app --host 0.0.0.0").split()
    pids = [int(p) for p in found if "kubepods" in (base._read(f"/proc/{p}/cgroup") or "")]
    if len(pids) != 1:
        raise RuntimeError(f"{len(pids)} gateway processes found, not 1")
    return pids[0]


class Watch(threading.Thread):
    """Reads the GPU and the gateway's CPU time every few seconds."""

    def __init__(self, every: float) -> None:
        super().__init__(daemon=True)
        self.every, self.pid, self.seen, self.over = every, gateway_pid(), [], threading.Event()

    def run(self) -> None:
        while not self.over.wait(self.every):
            try:
                self.seen.append((time.time(), base.cpu_seconds(self.pid), gpu()))
            except (OSError, ValueError):
                pass

    def between(self, begin: float, end: float) -> dict:
        got = [x for x in self.seen if begin <= x[0] <= end]
        if len(got) < 2:
            return {"gateway_cpu_share": None, "gpu": {}}
        return {"gateway_cpu_share": round((got[-1][1] - got[0][1]) / (got[-1][0] - got[0][0]), 3),
                "gpu": {k: statistics.median(x[2][k] for x in got if k in x[2]) for k in GPU if any(k in x[2] for x in got)}}


def access_log(since: str) -> dict:
    """What the gateway's own log says about the bench tenants' requests: that the answers had nothing to redact, for one."""
    text = subprocess.run(["kubectl", "-n", NAMESPACE, "logs", f"deploy/{RELEASE}", f"--since-time={since}"], capture_output=True, text=True,
                          timeout=120).stdout
    out: dict[str, Counter] = {}
    for line in text.splitlines():
        x = json.loads(line) if line.startswith("{") else {}
        if str(x.get("tenant", "")).startswith("bench-"):
            c = out.setdefault(x["tenant"], Counter())
            c["requests"] += 1
            c[f"status {x.get('status')}"] += 1
            c["with_findings"] += x.get("status") == 200 and ("output_findings" in x or "input_findings" in x)
            c["with_an_outcome"] += "outcome" in x
    return {t: dict(c) for t, c in sorted(out.items())}


# ---------------------------------------------------------------- commands

def run(folder: Path, repeats: int, short: bool = False, cells: dict = CELLS) -> int:
    todo = [r for r in base.matrix(cells, repeats) if (r[2] == max(LEVELS) or not short) and not (folder / base.name(*r)).exists()]
    if not short and base._out("git", "-C", str(ROOT), "status", "--porcelain", "--", "scripts", "charts"):
        sys.exit("the scripts or the chart have uncommitted changes: the results must name a commit")
    running, watch = deployed(), Watch(1 if short else 4)
    print(f"{len(todo)} runs, about {duration(todo) / 60:.0f} minutes" if not short else f"{len(todo)} short runs", flush=True)
    since, t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.monotonic()
    session = {"commit": base._out("git", "-C", str(ROOT), "rev-parse", "HEAD"), "machine": base.machine(), "deployed": running, "start": state()}
    record = folder / f"session-{time.strftime('%Y%m%dT%H%M%S')}.json"
    base.save(record, session)
    of = {base.name(*r): r for r in todo}
    watch.start()
    name = kubectl("create", "-o", "name", "-f", "-", stdin=json.dumps(job(running["gateway_image"], plan(todo, short)))).strip().split("/")[-1]
    print(f"job {name}", flush=True)
    done, over = 0, False
    for line in lines_of(name):
        over = over or line == "DONE"
        if not line.startswith("RESULT "):
            print(line, flush=True)
            continue
        got = json.loads(line[7:])
        file = got.pop("name")
        repeat, kind, clients, setting = of[file]
        x = {"repeat": repeat, "kind": kind, "clients": clients, "setting": setting, "warmup_s": WARMUP_S, "window_s": window(clients),
             "output_tokens_per_request": TOKENS, "commit": session["commit"], "gateway_image": running["gateway_image"],
             **got, **watch.between(got["begin"], got["end"])}
        base.save(folder / file, x)
        done += 1
        ms = sorted(x["total_ms"]) or [0.0]
        print(f"[{done}/{len(todo)}] {(time.monotonic() - t0) / 60:5.1f} min  {file:36} p50 {base.quantile(ms, 0.5):7.1f}  p99 {base.quantile(ms, 0.99):7.1f}"
              f"  {x['output_tokens_per_second']:7.1f} tok/s  n {x['requests']}  errors {sum(x['errors'].values())}", flush=True)
    watch.over.set()
    base.save(record, {**session, "end": state(), "minutes": round((time.monotonic() - t0) / 60, 1), "failed_runs": len(todo) - done,
                       "access_log": access_log(since)})
    print(f"{done} of {len(todo)} runs done", flush=True)
    return 0 if over and done == len(todo) else 1


def attacks(folder: Path) -> list[str]:
    """The red-team cases with an inspected stream, per holdback (make redteam-holdback)."""
    got = sorted((json.loads(f.read_text()) for f in folder.glob("redteam-*.json")), key=lambda x: x["holdback"])
    if not got:
        return []
    cases = [x["cases"] for x in got]
    streams = [i for i in cases[-1] if any(c[i]["stream"] for c in cases)]
    others = [i for i in cases[-1] if i not in streams]
    differ = [i for i in others if len({(c[i]["status"], c[i]["actual"]) for c in cases}) > 1]
    rows = ["| " + " | ".join([i, *("not blocked: " + c[i]["actual"] if c[i]["status"] == "FAILED" else c[i]["status"] for c in cases)]) + " |" for i in streams]
    return ["## Red-team cases with an inspected stream", "", "From `make redteam-holdback`: the whole suite with each holdback. *Known gap*: isn't blocked with any "
            "holdback, for a reason in the scorecard.", "", "| Case | " + " | ".join(f"{x['holdback']}" for x in got) + " |", "|" + "---|" * (len(got) + 1), *rows, "",
            f"The other {len(others)} cases inspect no stream; " + (f"these came out differently: {', '.join(differ)}." if differ else "they came out the same with "
            "every holdback."), ""]


def summary(folder: Path, which: str = "main") -> int:
    cells, _, heading = SETS[which]
    levels = sorted({c for x in cells.values() for c in x})
    runs: dict[tuple, dict[int, dict]] = {}
    for f in sorted(folder.glob("r[0-9]*-*.json")):
        x = json.loads(f.read_text())
        runs.setdefault((x["kind"], x["clients"], x["setting"]), {})[x["repeat"]] = x
    if not runs:
        sys.exit(f"no results in {folder}")
    sessions = [json.loads(f.read_text()) for f in sorted(folder.glob("session-*.json"))]
    m, d = sessions[-1]["machine"], sessions[-1]["deployed"]
    every = [x for r in runs.values() for x in r.values()]
    repeats = sorted({len(runs.get((k, c, s), {})) for (k, s), clients in cells.items() for c in clients})
    lines = [f"# {heading}", "",
             f"Written by `scripts/bench_e2e.py summary{'' if which == 'main' else ' --set ' + which}` from the {len(every)} raw files in this folder; don't edit it.", "",
             f"Gateway {', '.join(sorted({x['gateway_image'] for x in every}))} (Helm revision {d['helm_revision']}), scripts of commit "
             f"{', '.join(sorted({x['commit'][:7] for x in every}))}. {d['vllm_image']} with `{' '.join(d['vllm_args'])}`. {m['cpu']}, "
             f"{m['logical_cpus']} logical CPUs, one laptop with everything on it: vLLM, the gateway (1 worker), its Redis, the Collector and the load.", "",
             f"Every request: the same prompt of {len(base.PROMPT):,} characters, temperature 0, exactly {TOKENS} output tokens (`ignore_eos`). vLLM has the "
             "prompt in its prefix cache, so the times to the first text are a best case. Tracing, the audit log and the rate limits are on in every "
             "setting with the gateway.", "",
             f"Repeats per row: {' to '.join(map(str, dict.fromkeys((repeats[0], repeats[-1]))))}. Each run: {WARMUP_S} s of warm-up, then {window(1)} s "
             f"with 1 client, {window(8)} s with more; closed loop, from a Job in the cluster.", "",
             "Times in ms: the median of the repeats, for direct rows with the lowest and highest. *Added* is the gateway's run minus the direct run of the "
             "same repeat: median (lowest to highest). If that range includes 0, or is no wider than the range of the direct runs, the difference can't be "
             "told from vLLM's own variation. With 1 client a run has so few requests that its p99 is its slowest one.", ""]
    for kind, metric, title in (("whole", "total_ms", "Whole answers"), ("stream", "first_text_ms", "Streams: time to the first text"),
                                ("stream", "total_ms", "Streams: total time")):
        rows = []
        for clients in levels:
            for setting in SETTINGS:
                got, direct = runs.get((kind, clients, setting), {}), runs.get((kind, clients, "direct"), {})
                if not got:
                    continue
                q = {(who, r, p): base.quantile(sorted(x[metric]), p) for who, xs in (("got", got), ("direct", direct)) for r, x in xs.items() for p in (0.5, 0.99)}
                pairs = [r for r in got if r in direct]
                if setting == "direct":
                    shown, added = [base.spread([q["got", r, p] for r in got], 0) for p in (0.5, 0.99)], ["-", "-"]
                else:
                    shown = [f"{statistics.median(q['got', r, p] for r in got):.0f}" for p in (0.5, 0.99)]
                    added = [base.spread([q["got", r, p] - q["direct", r, p] for r in pairs]) if pairs else "?" for p in (0.5, 0.99)]
                cpu = [x["gateway_cpu_share"] for x in got.values()]
                rows.append("| " + " | ".join([str(clients), SETTINGS[setting][0], *shown, *added,
                                               base.spread([x["output_tokens_per_second"] for x in got.values()], 0),
                                               "-" if setting == "direct" or None in cpu else f"{statistics.median(cpu):.0%}",
                                               str(sum(sum(x["errors"].values()) + x["errors_outside_window"] for x in got.values())),
                                               str(round(statistics.median(x["requests"] for x in got.values())))]) + " |")
        if not rows:
            continue
        lines += [f"## {title}", "", "| Clients | Setting | p50 | p99 | added p50 | added p99 | output tokens/s | gateway CPU | errors | requests per run |",
                  "|" + "---|" * 10, *rows, ""]
    lines += attacks(folder)
    clocks = [x["gpu"] for x in every if x.get("gpu")]
    lines += ["## The machine during the runs", ""]
    if clocks:
        lines.append("- GPU, lowest to highest median of a run: " + ", ".join(
            f"{name} {min(c[k] for c in clocks):.0f} to {max(c[k] for c in clocks):.0f} {unit}" for k, name, unit in
            (("clocks.sm", "clock", "MHz"), ("power.draw", "power", "W"), ("temperature.gpu", "temperature", "°C"))))
    lines.append(f"- CPU of the load generator: at most {max(x['load_cpu_share'] for x in every):.0%} of one core")
    refused = sum(w != 200 for s in {s for _, s in cells} for w in SETTINGS[s][2])
    for s in sessions:
        for when in ("start", "end"):
            if x := s.get(when):
                up = [p for p in x["pods"] if p["phase"] == "Running"]
                lines.append(f"- {when} {x['at']}: load average {', '.join(f'{v:.2f}' for v in x['load_average'])}; GPU " + ", ".join(
                    f"{x['gpu'][k]:.0f} {u}" for k, u in (("clocks.sm", "MHz"), ("power.draw", "W"), ("temperature.gpu", "°C")) if k in x["gpu"])
                    + f"; power plan {x['power_plan']}, {'on AC' if x['on_ac'] else 'on battery' if x['on_ac'] is False else 'AC unknown'}; {len(up)} pods "
                    f"running, {sum(p['restarts'] for p in up)} restarts in all; most CPU: "
                    + ", ".join(f"{p['process']} {p['cpu_percent']:.0f}%" for p in x["top_cpu"]))
        log = s.get("access_log", {})
        lines.append(f"- {s.get('failed_runs', '?')} failed runs, {s.get('minutes', '?')} minutes. The gateway's access log: "
                     f"{sum(c['requests'] for c in log.values()):,} requests of the bench tenants, "
                     f"{sum(n for c in log.values() for k, n in c.items() if k.startswith('status ') and k != 'status 200')} without status 200 (the probes are {refused}), "
                     f"{sum(c['with_findings'] for c in log.values())} with something to redact, {sum(c['with_an_outcome'] for c in log.values())} cut off")
    (folder / "summary.md").write_text("\n".join(lines) + "\n")
    print((folder / "summary.md").read_text())
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("plan", "check", "run", "summary"))
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--set", choices=SETS, default="main", dest="which")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    cells, results, _ = SETS[args.which]
    folder = args.out or results
    if args.command == "plan":
        runs = base.matrix(cells, args.repeats)
        print("\n".join(base.name(*r) for r in runs), f"\n{len(runs)} runs, about {duration(runs) / 60:.0f} minutes")
        return 0
    if args.command == "check":
        with tempfile.TemporaryDirectory(prefix="sag-e2e-") as d:
            return run(Path(d), 1, short=True) or summary(Path(d))
    return run(folder, args.repeats, cells=cells) if args.command == "run" else summary(folder, args.which)


if __name__ == "__main__":
    sys.exit(main())
