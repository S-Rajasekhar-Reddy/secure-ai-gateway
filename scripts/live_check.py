"""Live check of the gateway against a real model server, using the OpenAI SDK.

Expects the tenant behind GATEWAY_KEY to have requests_per_minute: 4 and tokens_per_minute: 4000,
and a fresh minute (wait 60 s or flush the rate-limit keys before running).

    GATEWAY_KEY=sk-gw-... MODEL=Qwen/Qwen3-8B-FP8 python scripts/live_check.py

Checks, in order (each uses one request slot):
  1. non-streamed call: 200, x-ratelimit-* headers, usage reported
  2. streamed call without stream_options: no usage chunk reaches the client
  3. streamed call asking for usage: the usage chunk does reach the client
  4. request larger than the whole tokens/min limit: 400 request_exceeds_token_limit (no SDK retry)
  5. one more call: 429 with Retry-After (requests/min exhausted)
Compare the gateway's log lines: tokens_charged should equal the usage printed for 1 and 3.
"""
import os
import sys

import openai
from openai import OpenAI

BASE = os.environ.get("GATEWAY_URL", "http://localhost:8080/v1")
MODEL = os.environ.get("MODEL", "Qwen/Qwen3-8B-FP8")
client = OpenAI(base_url=BASE, api_key=os.environ["GATEWAY_KEY"], max_retries=0)
MSG = [{"role": "user", "content": "Count to 3."}]
failures = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")
    if not ok:
        failures.append(name)


# 1. non-streamed
raw = client.chat.completions.with_raw_response.create(model=MODEL, messages=MSG, max_tokens=40)
resp = raw.parse()
h = raw.headers
check("1 non-stream 200", resp.usage is not None, f"usage.total_tokens={resp.usage.total_tokens if resp.usage else None}")
check("1 rate-limit headers", all(f"x-ratelimit-{a}-{k}" in h for a in ("limit", "remaining", "reset")
                                  for k in ("requests", "tokens")),
      f"requests {h.get('x-ratelimit-remaining-requests')}/{h.get('x-ratelimit-limit-requests')}, "
      f"tokens {h.get('x-ratelimit-remaining-tokens')}/{h.get('x-ratelimit-limit-tokens')}, "
      f"request id {h.get('x-request-id')}")

# 2. streamed, client did not ask for usage
chunks = list(client.chat.completions.create(model=MODEL, messages=MSG, max_tokens=40, stream=True))
usage_chunks = [c for c in chunks if getattr(c, "usage", None) or not c.choices]
check("2 stream: injected usage chunk removed", not usage_chunks, f"{len(chunks)} chunks, {len(usage_chunks)} with usage")
text = "".join(c.choices[0].delta.content or "" for c in chunks if c.choices)
check("2 stream: content arrived", bool(text), f"{len(text)} chars")

# 3. streamed, client asked for usage
chunks = list(client.chat.completions.create(model=MODEL, messages=MSG, max_tokens=40, stream=True,
                                             stream_options={"include_usage": True}))
usage = [c.usage for c in chunks if getattr(c, "usage", None)]
check("3 stream: usage chunk kept when asked", len(usage) == 1, f"usage.total_tokens={usage[0].total_tokens if usage else None}")

# 4. larger than the whole per-minute token limit
try:
    client.chat.completions.create(model=MODEL, messages=MSG, max_tokens=4000, n=2)
    check("4 oversized request rejected", False, "got 200")
except openai.BadRequestError as e:
    code = (e.body or {}).get("code") if isinstance(e.body, dict) else None
    check("4 oversized request -> 400", code == "request_exceeds_token_limit", f"code={code}")

# 5. requests/min exhausted
try:
    client.chat.completions.create(model=MODEL, messages=MSG, max_tokens=10)
    check("5 requests/min -> 429", False, "got 200 (is requests_per_minute 4, and was the minute fresh?)")
except openai.RateLimitError as e:
    rh = e.response.headers
    code = (e.body or {}).get("code") if isinstance(e.body, dict) else None
    check("5 requests/min -> 429", code == "requests_rate_limit_exceeded" and "retry-after" in rh,
          f"code={code} retry-after={rh.get('retry-after')}s remaining-requests={rh.get('x-ratelimit-remaining-requests')}")

print(f"\n{'ALL PASSED' if not failures else 'FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
