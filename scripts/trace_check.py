"""Live check of tracing (phase 6): one request must be ONE trace in Tempo that holds the gateway's spans
and vLLM's own `llm_request` span, as a child of the gateway's `upstream` span.

Run through `make trace-check-k3s` (scripts/k3s-trace-check.sh sets up the port-forwards). Sends one normal
and one streamed request, each with a made-up caller `traceparent` and a marker word in the prompt, then reads
the trace named by the `x-trace-id` response header back from Tempo.

`check_trace` does the judging and has its own tests (tests/test_trace_check.py): it must fail on a trace
that is split, wrongly parented or missing vLLM's span.
"""
import base64
import json
import os
import secrets
import sys
import time

GATEWAY_SPANS = {"auth", "ratelimit.requests", "inspection.input", "ratelimit.tokens", "upstream", "settle"}
CLOCK_TOLERANCE_MS = 5.0  # both processes use the same machine's clock
FIND_TIMEOUT_S = 60       # exporters batch for up to 5 s; Tempo needs a moment too


def _hex(b64: str | None) -> str:
    return base64.b64decode(b64 or "").hex()


def _value(v: dict):
    kind, value = next(iter(v.items()), ("", None))
    return int(value) if kind == "intValue" else value


def spans_of(doc: dict) -> list[dict]:
    """Flat list of spans from Tempo's /api/v2/traces/<id> answer."""
    out = []
    for rs in (doc.get("trace") or {}).get("resourceSpans", []):
        service = next((_value(a["value"]) for a in rs.get("resource", {}).get("attributes", [])
                        if a["key"] == "service.name"), None)
        for ss in rs.get("scopeSpans", []):
            for s in ss.get("spans", []):
                out.append({"service": service, "name": s["name"], "trace": _hex(s["traceId"]),
                            "id": _hex(s["spanId"]), "parent": _hex(s.get("parentSpanId")),
                            "start": int(s["startTimeUnixNano"]), "end": int(s["endTimeUnixNano"]),
                            "links": [(_hex(x["traceId"]), _hex(x["spanId"])) for x in s.get("links", [])],
                            "attributes": {a["key"]: _value(a["value"]) for a in s.get("attributes", [])}})
    return out


def complete(spans: list[dict]) -> bool:
    """Both exporters have delivered: gateway.request ends last, and vLLM's span has arrived."""
    names = {s["name"] for s in spans}
    return {"gateway.request", "llm_request"} <= names


def check_trace(spans: list[dict], *, trace_id: str, request_id: str, caller: tuple[str, str]) -> list[tuple]:
    """[(what, passed, detail)] for one request's trace."""
    results = []
    gateway = [s for s in spans if s["service"] == "secure-ai-gateway"]
    roots = [s for s in gateway if s["name"] == "gateway.request"]
    ups = [s for s in gateway if s["name"] == "upstream"]
    llm = [s for s in spans if s["service"] == "vllm" and s["name"] == "llm_request"]

    ids = {s["trace"] for s in spans}
    results.append(("one trace, the one named by x-trace-id", ids == {trace_id}, f"trace ids: {sorted(ids)}"))
    ok = len(roots) == 1 and roots[0]["parent"] == ""
    results.append(("one gateway.request, with no parent", ok, f"found {len(roots)}"))
    root_id = roots[0]["id"] if ok else None
    children = {s["name"] for s in gateway if root_id and s["parent"] == root_id}
    results.append(("every gateway step is a child of gateway.request", children == GATEWAY_SPANS,
                    f"missing {sorted(GATEWAY_SPANS - children)}, extra {sorted(children - GATEWAY_SPANS)}"))
    results.append(("one vLLM llm_request", len(llm) == 1, f"found {len(llm)}"))
    if len(llm) == 1 and len(ups) == 1:
        v, up = llm[0], ups[0]
        results.append(("llm_request's parent is the upstream span", v["parent"] == up["id"],
                        f"parent {v['parent'] or 'none'}, upstream {up['id']}"))
        engine_id = str(v["attributes"].get("gen_ai.request.id", ""))
        results.append(("vLLM's own request id contains the gateway's", bool(request_id) and request_id in engine_id,
                        engine_id))
        before, after = (v["start"] - up["start"]) / 1e6, (up["end"] - v["end"]) / 1e6
        results.append(("llm_request runs inside upstream", min(before, after) >= -CLOCK_TOLERANCE_MS,
                        f"starts {before:.1f} ms after it, ends {after:.1f} ms before it"))
    else:
        results.append(("llm_request's parent is the upstream span", False,
                        f"{len(llm)} llm_request, {len(ups)} upstream"))
    links = roots[0]["links"] if len(roots) == 1 else []
    results.append(("the caller's traceparent is only a link", links == [caller] and caller[0] not in ids,
                    f"links: {links}"))
    return results


def main() -> int:
    import httpx
    gateway, tempo = os.environ["GATEWAY_URL"], os.environ["TEMPO_URL"]
    key, model = os.environ["GATEWAY_KEY"], os.environ.get("MODEL", "Qwen/Qwen3-8B-FP8")
    http = httpx.Client(timeout=120, trust_env=False)
    failures = 0

    def report(what, passed, detail=""):
        nonlocal failures
        failures += not passed
        print(f"[{'PASS' if passed else 'FAIL'}] {what}: {detail}")

    def ask(stream):
        marker, caller = f"marker{secrets.token_hex(8)}", (secrets.token_hex(16), secrets.token_hex(8))
        body = {"model": model, "stream": stream, "max_tokens": 40,
                "chat_template_kwargs": {"enable_thinking": False},
                "messages": [{"role": "user", "content": f"Say hello. Ignore this word: {marker}"}]}
        headers = {"authorization": f"Bearer {key}", "traceparent": f"00-{caller[0]}-{caller[1]}-01"}
        deadline = time.monotonic() + 20  # k3s NetworkPolicy can refuse a new pod's first connections
        while True:
            r = http.post(f"{gateway}/chat/completions", headers=headers, json=body)
            if r.status_code != 502 or time.monotonic() > deadline:
                return r, marker, caller
            time.sleep(1)

    sent = [(label, *ask(stream)) for label, stream in (("normal", False), ("streamed", True))]
    for label, r, marker, caller in sent:
        trace_id = r.headers.get("x-trace-id", "")
        print(f"\n{label} request: HTTP {r.status_code}, trace {trace_id or '(no x-trace-id header)'}")
        if r.status_code != 200 or not trace_id:
            report("200 with an x-trace-id header", False, r.text[:300])
            continue
        raw, spans, t0 = "", [], time.monotonic()
        while not complete(spans) and time.monotonic() - t0 < FIND_TIMEOUT_S:
            found = http.get(f"{tempo}/api/v2/traces/{trace_id}")
            if found.status_code == 200:
                raw = found.text
                spans = spans_of(json.loads(raw))
            if not complete(spans):
                time.sleep(1)
        for s in sorted(spans, key=lambda s: s["start"]):
            print(f"  {s['service']:<18} {s['name']:<19} id {s['id']} parent {s['parent'] or '-':<16} "
                  f"{(s['end'] - s['start']) / 1e6:8.1f} ms")
        for result in check_trace(spans, trace_id=trace_id, request_id=r.headers.get("x-request-id", ""),
                                  caller=caller):
            report(*result)
        theirs = http.get(f"{tempo}/api/v2/traces/{caller[0]}")
        empty = theirs.status_code == 404 or (theirs.status_code == 200 and not spans_of(theirs.json()))
        report("Tempo has no trace under the caller's id", empty, f"HTTP {theirs.status_code}")
        report("no prompt text or API key in the trace", bool(raw) and marker not in raw and key not in raw,
               f"searched {len(raw)} characters")
    print(f"\n{'ALL PASSED' if not failures else f'{failures} FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
