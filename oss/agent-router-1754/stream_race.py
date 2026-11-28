"""agent-router #1786 repro: streaming rate-limit race (cost read before the upstream ext_proc sets it).

Each trial: one streamed chat completion for a fresh x-tenant-id, then one probe request for the
same tenant. The example allows 10 input tokens/hour per tenant and our prompt is ~15 tokens, so:
  probe 429 -> the stream's token cost was charged       (correct)
  probe 200 -> the cost was lost                          (#1786: hits_addend read as null)
Also records whether the client got the complete stream (data: [DONE]).
    python stream_race.py http://localhost:18090 Qwen/Qwen3-8B-FP8 60
"""
import collections
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE, MODEL, N = sys.argv[1].rstrip("/"), sys.argv[2], int(sys.argv[3])
MAX_TOKENS = [1, 16, 128]
PROMPT = [{"role": "user", "content": "Where is the capital of Japan?"}]


def post(body, tenant, timeout=120):
    req = urllib.request.Request(
        f"{BASE}/v1/chat/completions", json.dumps(body).encode(),
        {"content-type": "application/json", "x-tenant-id": tenant, "x-repro-backend": "vllm-fqdn"})
    return urllib.request.urlopen(req, timeout=timeout)


def stream_once(tenant, max_tokens):
    t0 = time.monotonic()
    done, chunks, usage, err = False, 0, None, None
    try:
        with post({"model": MODEL, "messages": PROMPT, "max_tokens": max_tokens, "stream": True}, tenant) as r:
            for raw in r:
                line = raw.decode(errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    done = True
                    continue
                chunks += 1
                try:
                    u = json.loads(data).get("usage")
                    if u:
                        usage = u.get("prompt_tokens")
                except ValueError:
                    pass
    except urllib.error.HTTPError as e:
        err = f"HTTP {e.code}"
    except Exception as e:  # connection reset, incomplete read, timeout
        err = type(e).__name__
    return done, chunks, usage, err, (time.monotonic() - t0) * 1000


def probe(tenant):
    try:
        with post({"model": MODEL, "messages": PROMPT, "max_tokens": 1}, tenant) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__


run = uuid.uuid4().hex[:6]
stats = collections.Counter()
by_len = collections.defaultdict(collections.Counter)
for i in range(N):
    mt = MAX_TOKENS[i % len(MAX_TOKENS)]
    tenant = f"race-{run}-{i}"
    done, chunks, usage, err, ms = stream_once(tenant, mt)
    time.sleep(0.5)
    p = probe(tenant)
    charged = p == 429
    stats["trials"] += 1
    stats["stream_complete"] += done
    stats["stream_error"] += err is not None
    stats["cost_charged"] += charged
    stats["cost_lost"] += (p == 200)
    by_len[mt]["trials"] += 1
    by_len[mt]["lost"] += (p == 200)
    by_len[mt]["incomplete"] += (not done)
    flag = "" if (done and charged) else "   <-- " + ("COST LOST " if p == 200 else "") + ("INCOMPLETE STREAM" if not done else "")
    print(f"{i:3d} max_tokens={mt:3d} chunks={chunks:3d} done={done} usage_prompt={usage} err={err} "
          f"{ms:6.0f} ms  probe={p}{flag}", flush=True)

print("\nsummary:", dict(stats))
for mt, c in sorted(by_len.items()):
    print(f"  max_tokens={mt:3d}: trials={c['trials']} cost_lost={c['lost']} incomplete_streams={c['incomplete']}")
