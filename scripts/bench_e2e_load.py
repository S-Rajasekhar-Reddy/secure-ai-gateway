"""The load of scripts/bench_e2e.py. Runs in a pod of the gateway's image, given to `python -c`, so it needs only what is in there: httpx.
Reads its work from the env var PLAN (JSON) and prints a line `RESULT {...}` per run."""
import asyncio
import json
import os
import re
import resource
import time
from collections import Counter

import httpx

TEXT = re.compile(rb'"content":\s*"(?!")')
TOKENS = re.compile(rb'"completion_tokens":\s*(\d+)')


async def ask(http, run, body, tokens):
    """(seconds sent, first text, done; what went wrong or None). First text is None for a whole answer."""
    sent, first, tail, problem = time.time(), None, b"", None
    try:
        async with http.stream("POST", f"{run['url']}/v1/chat/completions", content=body,
                               headers={"authorization": f"Bearer {run['key']}", "content-type": "application/json"}) as r:
            async for chunk in r.aiter_raw():
                if first is None and TEXT.search(chunk):
                    first = time.time()
                tail = (tail + chunk)[-2000:]
        got = TOKENS.findall(tail)
        if r.status_code != 200:
            problem = f"status {r.status_code}"
        elif first is None or run["kind"] == "stream" and b"[DONE]" not in tail:
            problem = "incomplete answer"
        elif not got or int(got[-1]) != tokens:
            problem = "another number of tokens"
    except httpx.HTTPError as e:
        problem = type(e).__name__
    return sent, first if run["kind"] == "stream" else None, time.time(), problem


def share(sent, done, begin, end):
    """How much of a request's time is inside the window. Answers come in waves of `clients`, so counting only whole ones would make the
    token rate jump by a wave."""
    return max(0.0, min(done, end) - max(sent, begin)) / (done - sent)


async def load(run, plan):
    """Closed loop: every client sends its next request when the last one is answered."""
    body = json.dumps({**plan["body"], "stream": run["kind"] == "stream",
                       **({"stream_options": {"include_usage": True}} if run["kind"] == "stream" else {})}).encode()
    tokens, clients, answers = plan["body"]["max_tokens"], run["clients"], []
    start = time.time()
    begin, end = start + run["warmup_s"], start + run["warmup_s"] + run["window_s"]
    async with httpx.AsyncClient(limits=httpx.Limits(max_connections=clients, max_keepalive_connections=clients), timeout=120,
                                 trust_env=False) as http:
        async def client(i):
            await asyncio.sleep(min(2, run["warmup_s"]) * i / clients)  # over one answer's time, so that they don't all send at once
            while time.time() < end:
                answers.append(await ask(http, run, body, tokens))
                if answers[-1][3]:
                    await asyncio.sleep(0.5)  # not a flood of failing requests
        used = resource.getrusage(resource.RUSAGE_SELF)
        await asyncio.gather(*map(client, range(clients)))
        used2, wall = resource.getrusage(resource.RUSAGE_SELF), time.time() - start
    inside = [a for a in answers if begin <= a[2] <= end]
    good = [a for a in inside if a[3] is None]
    cpu = used2.ru_utime + used2.ru_stime - used.ru_utime - used.ru_stime
    return {"begin": begin, "end": end, "requests": len(good), "errors": dict(Counter(a[3] for a in inside if a[3])),
            "errors_outside_window": sum(a[3] is not None for a in answers) - sum(a[3] is not None for a in inside),
            "output_tokens_per_second": round(sum(tokens * share(s, d, begin, end) for s, _, d, p in answers if p is None) / run["window_s"], 1),
            "load_cpu_share": round(cpu / wall, 3), "total_ms": [round((d - s) * 1000, 1) for s, _, d, _ in good],
            "first_text_ms": [round((f - s) * 1000, 1) for s, f, _, _ in good if f is not None]}


def reachable(url):
    """A new pod's address is let through by the network policy only once k3s has seen the pod."""
    for _ in range(60):
        try:
            if httpx.get(url, timeout=2, trust_env=False).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise SystemExit(f"{url} can't be reached")


def probe(url, key, body):
    r = httpx.post(f"{url}/v1/chat/completions", json=body, headers={"authorization": f"Bearer {key}"}, timeout=60, trust_env=False)
    return r.status_code


def main():
    plan = json.loads(os.environ["PLAN"])
    for url in plan["health"]:
        reachable(url)
    for p in plan["probes"]:  # that each tenant really has its setting
        got = [probe(p["url"], p["key"], b) for b in p["bodies"]]
        if got != p["want"]:
            raise SystemExit(f"setting {p['setting']}: the probes got {got} instead of {p['want']}")
    print("READY", flush=True)
    for run in plan["runs"]:
        got = asyncio.run(load(run, plan))
        if run["name"]:  # the first one only warms the GPU up
            print("RESULT", json.dumps({"name": run["name"], **got}, separators=(",", ":")), flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
