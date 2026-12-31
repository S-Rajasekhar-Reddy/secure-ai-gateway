"""What the gateway adds to a request, without a model: the same load on a fixed-delay fake upstream, directly and through
the gateway (docs/design.md, phase 7, section 3a).

    python scripts/bench_overhead.py plan                  # the runs and how long they take
    python scripts/bench_overhead.py run                   # all of them; needs Redis on REDIS_URL (default localhost, db 15)
    python scripts/bench_overhead.py run --set diagnostic  # the upstream connection pool, not part of the published numbers
    python scripts/bench_overhead.py summary               # tables from the raw files
    python scripts/bench_overhead.py smoke                 # under 20 seconds, for CI: fails if the gateway adds more than SMOKE_LIMIT_MS

Closed loop: every client sends its next request when the last one is answered. Clients run in up to 4 processes, because one
process with 64 connections is itself the bottleneck. Every run starts a fresh gateway (uvicorn, 1 worker, limits in
Redis, as deployed). A run that is already in the results is skipped, so an interrupted matrix can go on.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "bench" / "results" / "phase7" / "overhead"
UPSTREAM, SINK, GATEWAY = 19180, 19181, 19190  # ports; the calls go to 127.0.0.1
KEY = "sk-gw-bench-local-only-do-not-use-in-shared-clusters"
SECRET = "AKIAIOSFODNN7EXAMPLE"  # AWS's documentation key
PROMPT = ("Please read these notes and write a short summary for the operations team. " + " ".join(
    f"In step {i} we checked the {what}, wrote down what we saw and agreed who follows up." for i, what in enumerate(
        ("power feeds", "fan trays", "uplinks", "spare parts", "access list", "monitoring", "backups", "time servers",
         "door locks", "cooling", "cable plan", "firmware", "consoles", "log shipping", "inventory", "labels", "alarms", "routing table",
         "load balancer", "name servers", "proxies", "certificates", "batteries", "storage", "contacts"), 1)))[:2000]
WARMUP_S, OVERHEAD_S = 5, 3
SMOKE_LIMIT_MS = 30  # added p50: 3 times what CI measured on 31 Dec (10.2 ms). For a change that breaks something, not for a slow runner
_TEXT = re.compile(rb'"content":\s*"(?!")')

OFF, FULL = {"inspection": {"enabled": False}}, {}
TRACING = {"tracing": {"otlp_endpoint": f"http://127.0.0.1:{SINK}"}}
AUDIT = {"audit": {"directory": "AUDIT_DIR", "checkpoint_otlp_endpoint": f"http://127.0.0.1:{SINK}"}}
SETTINGS = {
    "direct": ("Direct, no gateway", None),
    "off": ("Inspection off", OFF),
    "input": ("Input only", {"inspection": {"output": {"secrets": "off", "pii": "off"}}}),
    "input-output": ("Input + output", FULL),
    "tracing": ("Input + output + tracing", TRACING),
    "audit": ("Input + output + audit log", AUDIT),
    "all": ("Everything on, as deployed", {**TRACING, **AUDIT}),
    "all-pool100": ("Everything on, 100 kept-alive upstream connections", {**TRACING, **AUDIT}),
}
ENDS, MIDDLE = (1, 8, 32, 64), (8, 32)
MAIN = {("whole", "direct"): ENDS, ("whole", "off"): ENDS, ("whole", "input"): MIDDLE, ("whole", "input-output"): MIDDLE,
        ("whole", "tracing"): MIDDLE, ("whole", "audit"): MIDDLE, ("whole", "all"): ENDS,
        ("stream", "direct"): ENDS, ("stream", "off"): ENDS, ("stream", "input-output"): MIDDLE, ("stream", "all"): ENDS}
DIAGNOSTIC = {("whole", s): (32, 64) for s in ("direct", "all", "all-pool100")}
SETS = {"main": MAIN, "diagnostic": DIAGNOSTIC}


def window(kind: str, clients: int) -> int:
    """Seconds measured: longer where few requests fit."""
    return {("whole", True): 45, ("whole", False): 20, ("stream", True): 60, ("stream", False): 30}[kind, clients == 1]


def matrix(cells: dict, repeats: int) -> list[tuple[int, str, int, str]]:
    """(repeat, kind, clients, setting), in order. Settings that are compared run next to each other, and start with another one in each repeat."""
    runs = []
    for repeat in range(1, repeats + 1):
        for kind in ("whole", "stream"):
            for clients in ENDS:
                group = [s for (k, s), levels in cells.items() if k == kind and clients in levels]
                turn = (repeat - 1) * max(1, len(group) // 3) % len(group) if group else 0
                runs += [(repeat, kind, clients, s) for s in group[turn:] + group[:turn]]
    return runs


# ---------------------------------------------------------------- load: one process of clients

async def _clients(job: dict) -> dict:
    import httpx
    body = json.dumps(request_body(job["kind"] == "stream")).encode()
    headers = {"authorization": f"Bearer {KEY}", "content-type": "application/json"}
    begin, end, clients = job["begin"], job["end"], job["clients"]
    samples, errors = [], Counter()

    async def one(http) -> None:
        sent = time.monotonic()
        first = text = None
        tail, problem = b"", None
        try:
            async with http.stream("POST", f"{job['url']}/v1/chat/completions", content=body, headers=headers) as r:
                async for chunk in r.aiter_raw():
                    first = first or time.monotonic()
                    if text is None and _TEXT.search(chunk):
                        text = time.monotonic()
                    tail = (tail + chunk)[-400:]
            done = time.monotonic()
            if r.status_code != 200:
                problem = f"status {r.status_code}"
            elif text is None or (b"[DONE]" if job["kind"] == "stream" else b'"usage"') not in tail:
                problem = "incomplete answer"
        except httpx.HTTPError as e:
            done, problem = time.monotonic(), type(e).__name__
        if begin <= done <= end:
            if problem:
                errors[problem] += 1
            else:
                samples.append((done - sent, first - sent, text - sent))

    async with httpx.AsyncClient(limits=httpx.Limits(max_connections=clients, max_keepalive_connections=clients), timeout=60,
                                 trust_env=False) as http:
        async def client(i: int) -> None:
            # Spread over one answer's time, so that they don't all send at once.
            await asyncio.sleep(max(0, job["start"] - time.monotonic()) + (i + job["offset"]) * 0.05 / job["of"])
            while time.monotonic() < end:
                await one(http)
        await asyncio.gather(*map(client, range(clients)))
    return {"samples": samples, "errors": errors}


def request_body(stream: bool, prompt=PROMPT, **extra) -> dict:
    return {"model": "bench", "max_tokens": 100, "stream": stream, **extra,
            "messages": [{"role": "system", "content": "You are a helpful assistant."}, {"role": "user", "content": prompt}]}


def load(url: str, kind: str, clients: int, warmup: float, seconds: float, on_window) -> tuple[list, Counter, list]:
    """Run the clients. `on_window()` is called at the start and the end of the measured time; its results are the third value."""
    n = min(4, clients)
    start = time.monotonic() + 1.0  # when every process is up
    begin, end = start + warmup, start + warmup + seconds
    procs = []
    for i in range(n):
        job = {"url": url, "kind": kind, "clients": clients // n, "of": clients, "offset": i * (clients // n),
               "start": start, "begin": begin, "end": end}
        p = subprocess.Popen([sys.executable, __file__, "_clients"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        p.stdin.write(json.dumps(job))
        p.stdin.close()
        procs.append(p)
    marks = []
    for at in (begin, end):
        time.sleep(max(0, at - time.monotonic()))
        marks.append(on_window())
    samples, errors = [], Counter()
    for p in procs:
        got = json.loads(p.stdout.read())
        if p.wait():
            raise RuntimeError("a load process failed")
        samples += got["samples"]
        errors.update(got["errors"])
    return samples, errors, marks


# ---------------------------------------------------------------- servers

def _get(url: str, body: dict | None = None) -> tuple[int, bytes]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data, {"authorization": f"Bearer {KEY}", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@contextmanager
def server(app: str, port: int, log: Path, *flags: str, **env: str):
    """A uvicorn process that is up inside the block. The port must be free: otherwise something else would be measured."""
    import socket
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
    with log.open("wb") as out:
        p = subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(port), "--no-access-log",
                              "--no-proxy-headers", *flags], cwd=ROOT / "scripts", env={**os.environ, **env}, stdout=out, stderr=out)
        try:
            for _ in range(200):
                if p.poll() is not None:
                    raise RuntimeError(f"{app} stopped: {log.read_text()[-2000:]}")
                try:
                    _get(f"http://127.0.0.1:{port}/healthz")
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"{app} didn't start")
            yield p
        finally:
            p.terminate()
            p.wait(20)


def big_pool():
    """The gateway's app with a larger pool of kept-alive upstream connections (httpx keeps 20 by default). Diagnostic only."""
    import functools

    import httpx

    from gateway import handlers
    handlers.httpx.AsyncClient = functools.partial(httpx.AsyncClient, limits=httpx.Limits(max_connections=100, max_keepalive_connections=100))
    from gateway.app import app
    return app


def gateway_config(setting: str, audit_dir: str) -> dict:
    cfg = json.loads(json.dumps(SETTINGS[setting][1]).replace("AUDIT_DIR", audit_dir))
    return {**cfg, "upstreams": {"fake": {"base_url": f"http://127.0.0.1:{UPSTREAM}"}}, "models": {"bench": {"upstream": "fake"}},
            "default_limits": {"requests_per_minute": 10**9, "tokens_per_minute": 10**12},  # checked, never reached
            "rate_limit": {"backend": "redis", "redis_key_prefix": "sag:bench:"},
            "tenants": [{"name": "bench", "key_sha256": [hashlib.sha256(KEY.encode()).hexdigest()], "models": ["bench"]}]}


@contextmanager
def gateway(setting: str, tmp: Path):
    audit = tmp / "audit"
    audit.mkdir()
    config = tmp / "gateway.yaml"  # JSON is YAML
    config.write_text(json.dumps(gateway_config(setting, str(audit))))
    env = {"GATEWAY_CONFIG": str(config), "REDIS_URL": os.environ.get("REDIS_URL", "redis://localhost:6379/15"),
           "AUDIT_ADDRESS_KEY": "bench-address-key"}
    app = ("bench_overhead:big_pool", "--factory") if setting.endswith("pool100") else ("gateway.app:app",)
    with server(app[0], GATEWAY, tmp / "gateway.log", *app[1:], **env) as p:
        yield p


def check_setting(setting: str) -> None:
    """That the gateway really does what the setting says: one request that input inspection refuses, one that output inspection does."""
    url = f"http://127.0.0.1:{GATEWAY}/v1/chat/completions"
    got = _get(url, request_body(False, SECRET))[0], _get(url, request_body(False, logprobs=True))[0]
    want = {"off": (200, 200), "input": (400, 200)}.get(setting, (400, 400))
    if got != want:
        raise RuntimeError(f"setting {setting}: the two probes got {got} instead of {want}")


def cpu_seconds(pid: int) -> float:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


# ---------------------------------------------------------------- one run

def quantile(xs: list[float], q: float) -> float:
    """The smallest value that at least a share `q` of them don't exceed."""
    return xs[max(0, -int(-q * len(xs) // 1) - 1)]


def stats(seconds: list[float]) -> dict:
    ms = sorted(x * 1000 for x in seconds)
    histogram = Counter(round(x, 1) for x in ms)
    return {"p50": round(quantile(ms, 0.5), 3), "p99": round(quantile(ms, 0.99), 3), "mean": round(statistics.fmean(ms), 3),
            "max": round(ms[-1], 3), "histogram_0.1ms": {str(k): n for k, n in sorted(histogram.items())}}


def measure(kind: str, clients: int, setting: str, warmup: float, seconds: float, upstream_pid: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="sag-bench-") as d:
        tmp = Path(d)
        if setting == "direct":
            return _measure(f"http://127.0.0.1:{UPSTREAM}", kind, clients, warmup, seconds, {"upstream": upstream_pid})
        spans = int(_get(f"http://127.0.0.1:{SINK}/spans")[1])
        with gateway(setting, tmp) as p:
            check_setting(setting)
            out = _measure(f"http://127.0.0.1:{GATEWAY}", kind, clients, warmup, seconds, {"upstream": upstream_pid, "gateway": p.pid})
        # After the gateway has stopped, so that everything is out.
        lines = [json.loads(x) for x in (tmp / "gateway.log").read_text().splitlines() if x.startswith("{")]
        done = [x for x in lines if x.get("status") == 200]
        out["whole_run"] = {"requests": len(lines), "with_findings": sum("input_findings" in x or "output_findings" in x for x in done),
                            "spans_received": int(_get(f"http://127.0.0.1:{SINK}/spans")[1]) - spans,
                            "audit_events": sum(f.read_bytes().count(b"\n") for f in (tmp / "audit").iterdir()),
                            "gateway_errors": sum(x.get("status", 500) >= 500 or "outcome" in x for x in lines)}
        traced, audited = "tracing" in SETTINGS[setting][1], "audit" in SETTINGS[setting][1]
        r = out["whole_run"]
        if r["with_findings"] or bool(r["spans_received"]) != traced or bool(r["audit_events"]) != audited:
            raise RuntimeError(f"setting {setting} didn't do what it says: {r}")
        return out


def _measure(url: str, kind: str, clients: int, warmup: float, seconds: float, pids: dict[str, int]) -> dict:
    samples, errors, (a, b) = load(url, kind, clients, warmup, seconds, lambda: {k: cpu_seconds(p) for k, p in pids.items()})
    if not samples:
        raise RuntimeError(f"no answers: {dict(errors)}")
    total, first, text = zip(*samples, strict=True)
    out = {"requests": len(samples), "errors": dict(errors), "requests_per_second": round(len(samples) / seconds, 2),
           "cpu_share": {k: round((b[k] - a[k]) / seconds, 3) for k in pids}, "total_ms": stats(total)}
    return out if kind == "whole" else {**out, "first_byte_ms": stats(first), "first_text_ms": stats(text)}


@contextmanager
def fakes():
    with tempfile.TemporaryDirectory(prefix="sag-bench-") as d, server("bench_upstream:app", UPSTREAM, Path(d) / "u.log") as up, \
            server("bench_upstream:app", SINK, Path(d) / "s.log"):
        yield up.pid


# ---------------------------------------------------------------- the machine

def _out(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.replace("\r", "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def machine() -> dict:
    cpu = re.search(r"model name\s*:\s*(.+)", _read("/proc/cpuinfo") or "")
    return {"cpu": cpu[1] if cpu else platform.processor(), "logical_cpus": os.cpu_count(), "kernel": platform.release(),
            "wsl2": "microsoft" in platform.release().lower(),
            "governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor") or "not visible",
            "python": platform.python_version(),
            "packages": {p: version(p) for p in ("uvicorn", "uvloop", "httptools", "httpx", "starlette", "fastapi", "redis", "opentelemetry-sdk")},
            "redis_server": _out("docker", "exec", "redis", "redis-server", "--version").partition(" sha")[0] or "unknown"}


def state() -> dict:
    """What else the machine is doing. Process names only, not their command lines."""
    second = _out("top", "-b", "-w", "200", "-n", "2", "-d", "2").split("\ntop - ")[-1].splitlines()
    table = [x.split(None, 11) for x in second if re.match(r"\s*\d+ ", x)]
    top = [{"process": x[11], "cpu_percent": float(x[8])} for x in table if len(x) == 12 and x[11] != "top"]
    plan = re.search(r"\((.+)\)", _out("powercfg.exe", "/getactivescheme"))
    ac = next((v for p in sorted(Path("/sys/class/power_supply").glob("A*")) if (v := _read(f"{p}/online"))), None)
    return {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "load_average": os.getloadavg(),
            "top_cpu": sorted(top, key=lambda x: -x["cpu_percent"])[:5], "power_plan": plan[1] if plan else "unknown",
            "on_ac": {"1": True, "0": False}.get(ac)}


# ---------------------------------------------------------------- commands

def name(repeat: int, kind: str, clients: int, setting: str) -> str:
    return f"r{repeat}-{kind}-c{clients:02d}-{setting}.json"


def duration(runs) -> int:
    return sum(WARMUP_S + window(kind, clients) + OVERHEAD_S for _, kind, clients, _ in runs)


def save(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.with_suffix(".tmp").write_text(json.dumps(obj, indent=1) + "\n")
    path.with_suffix(".tmp").rename(path)


def run(which: str, repeats: int, out: Path) -> int:
    folder = out / which
    todo = [r for r in matrix(SETS[which], repeats) if not (folder / name(*r)).exists()]
    if _out("git", "-C", str(ROOT), "status", "--porcelain", "--", "gateway", "scripts", "requirements.lock"):
        sys.exit("the gateway or the scripts have uncommitted changes: the results must name a commit")
    print(f"{len(todo)} runs, about {duration(todo) / 60:.0f} minutes", flush=True)
    session = {"commit": _out("git", "-C", str(ROOT), "rev-parse", "HEAD"), "machine": machine(), "start": state()}
    record, t0, failed = folder / f"session-{time.strftime('%Y%m%dT%H%M%S')}.json", time.monotonic(), 0
    save(record, session)
    with fakes() as upstream_pid:
        for i, (repeat, kind, clients, setting) in enumerate(todo, 1):
            settings = {"repeat": repeat, "kind": kind, "clients": clients, "setting": setting, "warmup_s": WARMUP_S,
                        "window_s": window(kind, clients), "commit": session["commit"], "at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
            try:
                result = measure(kind, clients, setting, WARMUP_S, window(kind, clients), upstream_pid)
            except Exception as e:  # one bad run shouldn't cost the hour; running again fills the hole
                failed += 1
                print(f"[{i}/{len(todo)}] {name(repeat, kind, clients, setting)} FAILED: {type(e).__name__}: {e}", flush=True)
                continue
            save(folder / name(repeat, kind, clients, setting), {**settings, **result})
            t = result["total_ms"]
            print(f"[{i}/{len(todo)}] {(time.monotonic() - t0) / 60:5.1f} min  {name(repeat, kind, clients, setting):36} "
                  f"{result['requests_per_second']:7.1f}/s  p50 {t['p50']:7.1f}  p99 {t['p99']:7.1f}  errors {sum(result['errors'].values())}",
                  flush=True)
    save(record, {**session, "end": state(), "minutes": round((time.monotonic() - t0) / 60, 1), "failed_runs": failed})
    print(f"done, {failed} failed", flush=True)
    return 1 if failed else 0


def spread(values: list[float], digits=1) -> str:
    """The median of the repeats, and the lowest and highest."""
    return f"{statistics.median(values):.{digits}f} ({min(values):.{digits}f} to {max(values):.{digits}f})"


def table(runs: dict, which: str) -> list[str]:
    cells, lines = SETS[which], []
    metrics = {"whole": [("total_ms", "Whole answers")],
               "stream": [("first_byte_ms", "Streams: time to the first byte"), ("first_text_ms", "Streams: time to the first text"),
                          ("total_ms", "Streams: total time")]}
    for kind, parts in metrics.items():
        for metric, title in parts:
            rows = []
            for clients in ENDS:
                for (k, setting), levels in cells.items():
                    got = runs.get((kind, clients, setting), {})
                    if k != kind or clients not in levels or not got:
                        continue
                    base = runs.get((kind, clients, "direct"), {})
                    pairs = [(got[r][metric], base[r][metric]) for r in got if r in base]
                    added = ["-"] * 3 if setting == "direct" else [spread([g[q] - b[q] for g, b in pairs]) if pairs else "?"
                                                                   for q in ("p50", "p99", "mean")]
                    median = [f"{statistics.median(x[metric][q] for x in got.values()):.1f}" for q in ("p50", "p99", "mean")]
                    share = [x["cpu_share"].get("gateway") for x in got.values()]
                    rows.append("| " + " | ".join([
                        str(clients), SETTINGS[setting][0], *median, *added,
                        f"{statistics.median(x['requests_per_second'] for x in got.values()):.0f}",
                        "-" if None in share else f"{statistics.median(share):.0%}",
                        str(sum(sum(x["errors"].values()) for x in got.values())),
                        str(round(statistics.median(x["requests"] for x in got.values())))]) + " |")
            if rows:
                lines += [f"## {title}", "", "| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU "
                          "| errors | requests per run |", "|" + "---|" * 12, *rows, ""]
    return lines


def summary(which: str, out: Path) -> int:
    folder, runs, commits = out / which, {}, set()
    for f in sorted(folder.glob("r*-*.json")):
        x = json.loads(f.read_text())
        runs.setdefault((x["kind"], x["clients"], x["setting"]), {})[x["repeat"]] = x
        commits.add(x["commit"][:7])
    if not runs:
        sys.exit(f"no results in {folder}")
    expected = {(k, c, s) for (k, s), levels in SETS[which].items() for c in levels}
    repeats = sorted({len(runs.get(c, {})) for c in expected})
    sessions = [json.loads(f.read_text()) for f in sorted(folder.glob("session-*.json"))]
    m = sessions[-1]["machine"]
    lines = [f"# Gateway-only latency{' (diagnostic, not for publishing)' if which == 'diagnostic' else ''}", "",
             f"Written by `scripts/bench_overhead.py summary --set {which}` from the {sum(map(len, runs.values()))} raw files in `{which}/`; "
             "don't edit it.", "",
             f"Commit {', '.join(sorted(commits))}. {m['cpu']}, {m['logical_cpus']} logical CPUs{', WSL2' if m['wsl2'] else ''}, Python {m['python']}, "
             f"governor {m['governor']}. The gateway is uvicorn with 1 worker and limits in {m['redis_server']}. Upstream: a fake that answers after 50 ms; "
             "streams are 100 pieces, 5 ms apart. Prompt 2,000 characters, answer 500, nothing in them to redact.", "",
             f"Repeats per row: {' to '.join(map(str, dict.fromkeys((repeats[0], repeats[-1]))))}. Each run: {WARMUP_S} s of warm-up, then " + "; ".join(
                 f"{'streams' if k == 'stream' else 'whole answers'} {window(k, 1)} s with 1 client, {window(k, 8)} s with more" for k in ("whole", "stream")) + ".", "",
             "Times in ms: the median of the repeats. *Added* is the gateway's run minus the direct run of the same repeat: median (lowest to "
             "highest). *Gateway CPU* near 100% means that the one worker is saturated: what is added there is mostly waiting for it, not "
             "the cost of a request. The load is a closed loop.", "", *table(runs, which), "## The machine during the runs", ""]
    for s in sessions:
        for when in ("start", "end"):
            if x := s.get(when):
                lines.append(f"- {when} {x['at']}: load average {', '.join(f'{v:.2f}' for v in x['load_average'])}; power plan {x['power_plan']}, "
                             f"{'on AC' if x['on_ac'] else 'on battery' if x['on_ac'] is False else 'AC unknown'}; most CPU: "
                             + ", ".join(f"{p['process']} {p['cpu_percent']:.0f}%" for p in x["top_cpu"]))
        lines.append(f"- {s.get('failed_runs', '?')} failed runs, {s.get('minutes', '?')} minutes")
    path = out / f"summary{'' if which == 'main' else '-' + which}.md"
    path.write_text("\n".join(lines) + "\n")
    print(path.read_text())
    return 0


def smoke() -> int:
    with fakes() as pid:
        direct, through = (measure("whole", 8, s, 2, 5, pid) for s in ("direct", "all"))
    return judge(direct, through)


def judge(direct: dict, through: dict) -> int:
    a, b = direct["total_ms"]["p50"], through["total_ms"]["p50"]
    errors = sum(direct["errors"].values()) + sum(through["errors"].values())
    problems = [f"more than {SMOKE_LIMIT_MS} ms added"] * (b - a > SMOKE_LIMIT_MS) + ["requests failed"] * (errors > 0)
    print(f"Latency smoke, 8 clients, 5 s, everything on: p50 direct {a:.1f} ms, gateway {b:.1f} ms, added {b - a:.1f} ms "
          f"(limit {SMOKE_LIMIT_MS}); errors {errors}; gateway CPU {through['cpu_share']['gateway']:.0%}: "
          + (f"FAILED, {' and '.join(problems)}" if problems else "ok"))
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("plan", "run", "summary", "smoke", "_clients"))
    ap.add_argument("--set", choices=SETS, default="main", dest="which")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", type=Path, default=RESULTS)
    args = ap.parse_args()
    if args.command == "_clients":
        json.dump(asyncio.run(_clients(json.load(sys.stdin))), sys.stdout)
        return 0
    if args.command == "plan":
        runs = matrix(SETS[args.which], args.repeats)
        print("\n".join(name(*r) for r in runs), f"\n{len(runs)} runs, about {duration(runs) / 60:.0f} minutes")
        return 0
    if args.command == "smoke":
        return smoke()
    return run(args.which, args.repeats, args.out) if args.command == "run" else summary(args.which, args.out)


if __name__ == "__main__":
    sys.exit(main())
