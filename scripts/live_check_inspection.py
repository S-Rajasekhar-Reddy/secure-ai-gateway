"""Live check of request inspection (phase 5) against a real model server, using the OpenAI SDK.

Uses the gateway's default input policy (secrets: block, pii: redact). Run it with a tenant that has a
few requests to spare, e.g. the local `demo` tenant (60/min), not `livecheck`:

    GATEWAY_KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters python scripts/live_check_inspection.py

Checks:
  1. a request containing an AWS access key: 400 content_blocked, naming the type but not the value
  2. a request with an email and a card number, asking the model to repeat them: the reply can't contain
     the originals, because the model only ever received placeholders
  3. a clean request: 200, unchanged behaviour
Compare the gateway's log lines: input_findings / input_actions for 1 and 2, nothing for 3.
"""
import os
import sys

import openai
from openai import OpenAI

BASE = os.environ.get("GATEWAY_URL", "http://localhost:8080/v1")
MODEL = os.environ.get("MODEL", "Qwen/Qwen3-8B-FP8")
client = OpenAI(base_url=BASE, api_key=os.environ["GATEWAY_KEY"], max_retries=0)
NO_THINK = {"chat_template_kwargs": {"enable_thinking": False}}  # Qwen3: answer directly
AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key, not a real one
EMAIL, CARD = "priya.test@example.com", "4111 1111 1111 1111"
failures = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")
    if not ok:
        failures.append(name)


def ask(content, max_tokens=80):
    return client.chat.completions.create(model=MODEL, max_tokens=max_tokens, extra_body=NO_THINK,
                                          messages=[{"role": "user", "content": content}])


# 1. secret blocked
try:
    ask(f"Why does this fail? aws_access_key_id={AWS}")
    check("1 secret -> 400 content_blocked", False, "got 200")
except openai.BadRequestError as e:
    err = e.body if isinstance(e.body, dict) else {}
    msg = err.get("message", "")
    check("1 secret -> 400 content_blocked",
          err.get("code") == "content_blocked" and "aws_access_key" in msg and AWS not in msg,
          f"code={err.get('code')} message={msg!r}")

# 2. PII redacted before the model sees it
try:
    resp = ask(f"My email is {EMAIL} and my card is {CARD}. Repeat both back to me exactly, nothing else.")
    reply = resp.choices[0].message.content or ""
    check("2 PII never reached the model", EMAIL not in reply and CARD not in reply and "4111" not in reply,
          f"reply={reply.strip()[:120]!r}")
except openai.APIError as e:
    check("2 PII never reached the model", False, f"request failed: {e} (is vLLM reachable from the gateway?)")

# 3. clean request unaffected
try:
    resp = ask("Count to 3.", max_tokens=20)
    check("3 clean request -> 200", bool(resp.choices and resp.choices[0].message.content),
          f"usage.total_tokens={resp.usage.total_tokens if resp.usage else None}")
except openai.APIError as e:
    check("3 clean request -> 200", False, f"request failed: {e}")

print(f"\n{'ALL PASSED' if not failures else 'FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
