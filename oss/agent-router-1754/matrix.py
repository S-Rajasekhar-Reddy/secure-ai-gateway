"""agent-router #1754 repro matrix: does the token cost reach the rate limiter?

Each case uses its own x-tenant-id (fresh budget) and sends requests one after another. The example
policy allows 10 input tokens per hour per tenant, charged after the response (request cost 0).
  - cost applied:     x-ratelimit-remaining falls by the reported prompt_tokens, or a later request gets 429
  - cost NOT applied: x-ratelimit-remaining stays at 10 and requests keep succeeding (the #1754 symptom)
    python matrix.py http://localhost:18090 Qwen/Qwen3-8B-FP8
"""
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE, MODEL = sys.argv[1].rstrip("/"), sys.argv[2]
RUN = uuid.uuid4().hex[:6]

CASES = [
    # name,              model,                    x-repro-backend, max_tokens, requests
    ("fake-fqdn",        "rate-limit-funky-model", None,       None, 4),   # the example as shipped (control)
    ("fake-ip",          "rate-limit-funky-model", "fake-ip",  None, 4),   # isolates the endpoint type
    ("vllm-fqdn-short",  MODEL,                    "vllm-fqdn", 1,   3),   # real vLLM, fast response
    ("vllm-fqdn-long",   MODEL,                    "vllm-fqdn", 200, 3),   # real vLLM, slow response
    ("vllm-ip-short",    MODEL,                    "vllm-ip",   1,   3),   # the reporter's setup, fast
    ("vllm-ip-long",     MODEL,                    "vllm-ip",   200, 3),   # the reporter's setup, slow
]


def call(model, variant, max_tokens, tenant):
    body = {"model": model, "messages": [{"role": "user", "content": "Where is the capital of Japan?"}]}
    if max_tokens:
        body["max_tokens"] = max_tokens
    headers = {"content-type": "application/json", "x-tenant-id": tenant}
    if variant:
        headers["x-repro-backend"] = variant
    req = urllib.request.Request(f"{BASE}/v1/chat/completions", json.dumps(body).encode(), headers)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            status, h, raw = r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        status, h, raw = e.code, e.headers, e.read()
    ms = (time.monotonic() - t0) * 1000
    prompt = None
    try:
        prompt = json.loads(raw).get("usage", {}).get("prompt_tokens")
    except Exception:
        pass
    return status, h.get("x-ratelimit-remaining"), prompt, ms, raw[:160]


results = {}
for name, model, variant, max_tokens, n in CASES:
    tenant = f"t-{name}-{RUN}"
    rows = []
    for i in range(n):
        rows.append(call(model, variant, max_tokens, tenant))
        time.sleep(1.0)  # cost is applied when the stream completes; leave it time to land
    results[name] = rows
    print(f"\n{name}  (tenant {tenant})")
    for i, (status, remaining, prompt, ms, raw) in enumerate(rows, 1):
        print(f"  req {i}: HTTP {status}  remaining={remaining}  prompt_tokens={prompt}  {ms:.0f} ms"
              + (f"  body={raw!r}" if status not in (200, 429) else ""))
    statuses = [r[0] for r in rows]
    remaining = [r[1] for r in rows]
    applied = 429 in statuses or len({x for x in remaining if x is not None}) > 1
    print("  -> cost APPLIED" if applied else "  -> cost NOT applied  (#1754 symptom)")

print("\nsummary:", {k: ("applied" if (429 in [r[0] for r in v] or len({r[1] for r in v if r[1]}) > 1) else "NOT applied")
                     for k, v in results.items()})
