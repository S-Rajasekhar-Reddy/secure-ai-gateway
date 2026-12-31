# secure-ai-gateway

[![CI](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/actions/workflows/ci.yml)

An OpenAI-compatible security gateway for self-hosted LLMs. It puts identity, limits, data-loss
controls and an audit trail in front of a model server, so teams can share one GPU deployment safely.

**Status: work in progress (started 28 Nov 2026).** Built so far: API-key auth, per-tenant model
access, routing, streaming proxy to vLLM, per-tenant rate limits (in memory or in Redis), and a
container image plus Helm chart that runs it on k3s next to my
[vLLM platform](https://github.com/S-Rajasekhar-Reddy/llm-inference-platform).
Phase 5 built (20 Dec): secret and PII inspection of requests and model output, and prompt-injection
heuristics, all measured (below and in [evals/results](evals/results)).
Phase 6 built (30 Dec): OpenTelemetry traces, a tamper-evident audit log and an MCP proxy with per-tenant tool
rules, all checked on k3s ([results](#phase-6-results-30-dec-2026)).
Phase 7 built (31 Dec): a red-team suite that runs in CI, and the latency the gateway adds, measured with and
without a real model behind it ([results and known gaps](#phase-7-results-dec-2026)).

Design and threat model: [docs/design.md](docs/design.md).

## What it does

- **Auth:** `Authorization: Bearer sk-gw-…` keys, 256-bit random, stored only as SHA-256 hashes.
- **Per-tenant model access:** each tenant sees and calls only its own models; unknown and forbidden models get the same 404.
- **Routing:** public model names map to upstream backends, with optional renaming.
- **Proxy:** `/v1/chat/completions`, `/v1/completions` and `/v1/models`, including streamed (SSE) responses.
- **Rate limits:** per-tenant requests per minute and tokens per minute. Tokens are reserved up front
  (prompt size + `max_tokens`) and settled from the response's `usage`, including streamed responses.
  Over the limit: `429` with `Retry-After` and OpenAI-style `x-ratelimit-*` headers. Each model has a
  default and a cap for `max_tokens`. Counters live in memory (one replica) or in Redis (shared
  across replicas; one atomic Lua script per update, using Redis's clock). If the limiter fails,
  requests get `503` by default (configurable).
- **Request inspection (secrets and PII):** the text a request sends to the model is scanned for AWS
  keys, GitHub tokens, `sk-` API keys, private keys, JWTs, emails, phone numbers, card numbers (Luhn),
  Aadhaar (Verhoeff checksum) and PAN. Per tenant and category: `redact` (numbered placeholders such as
  `[EMAIL_1]`), `block` (`400 content_blocked`, naming the type, never the value), `flag` (log only)
  or `off`. Defaults: secrets blocked, PII redacted. Every string of the request is scanned, not only
  messages: names, tool definitions, JSON schemas, tool-call arguments. Where a placeholder would break the field (`stop`, a
  schema's `enum`), `redact` refuses the request. Images are not read; content parts other than `text` and `image_url` are refused (`400 unsupported_content_part`). Detector patterns are tested to stay linear on adversarial input. `make eval` measures
  them on a seeded synthetic set of 3,160 samples: 98.0% precision, 96.2% recall, with known gaps
  listed ([evals/results/pii.md](evals/results/pii.md)). Synthetic data, so a baseline, not a guarantee.
- **Output inspection:** model output is scanned with the same detectors, including Qwen3's thinking text
  (`reasoning_content`). Non-streamed responses are scanned whole; streams through a holdback window
  (256 characters by default) so values split across chunks are still caught, at the cost of the first
  ~256 characters arriving together ([measured](#how-to-read-the-two)). Whole responses are also scanned with
  invisible characters taken out; streams are not (known gap D23). Private keys and JWTs are held until they end. Default: redact. `block` ends the choice with
  `finish_reason: "content_filter"`. Responses that can't be inspected fail closed (502), and
  `logprobs` and token ids are refused while output inspection is on (they would carry the unredacted tokens).
- **Prompt-injection heuristics:** 17 named, weighted rules (instruction override in English, German and a few other languages,
  role hijack, prompt extraction, role-marker impersonation, fake transcripts...) on normalized text, so
  zero-width characters and "i g n o r e" don't slip past. Scored on user and tool messages, not on the
  app's own system prompt. Default `flag` (score and rules logged); `block` per tenant. On the public
  deepset/prompt-injections test split: 100% precision, 0% false positives, but only 28.3% recall
  (18.3% before tuning on its train split). Heuristics catch copy-paste attacks, not paraphrases: a
  first layer, not a defence on its own.
- **Input limits:** JSON only, body size cap enforced while reading.
- **Request smuggling guard:** the body is parsed once and re-serialized before forwarding, so the backend sees exactly what was checked.
- **Backend errors hidden:** upstream 5xx, 401 and 403 become a generic `502`; connection errors `502`, timeouts `504`.
- **Logs:** one JSON line per request with tenant, model, status, tokens, timings and counts of what
  inspection found; never prompts, completions, keys or matched values.

- **Audit log (tamper-evident, optional):** one line per decision (who was refused what and why, what inspection
  did) and per finished request, each chained to the one before by SHA-256. `scripts/verify_audit.py` names the
  first line that was edited, deleted or reordered. Checkpoints kept outside the gateway's reach also show
  cut-off or rewritten logs; one that the Collector didn't take is sent again. If an event can't be written, requests get `503` by default. Floods of refusals (bad keys,
  or a tenant over its limit) are counted once a minute instead of written one by one. Client addresses are only in it as a
  keyed hash. Limits are listed in the [design](docs/design.md).
- **MCP proxy (off unless configured):** `POST /mcp/<server>` in front of MCP servers, protocol revision
  2026-07-28 only. Same keys and requests-per-minute limit as chat. A tenant reaches only the servers and methods
  listed for it, and by default no tools. The version, method and tool name in the headers must
  match the body, and the headers sent on are rebuilt from it. Requests with an `Origin` that isn't listed are
  refused first. Every refusal is in the audit log with its reason (repeated ones as a count). The gateway's own errors are JSON-RPC errors with
  the real HTTP status, so SDK clients can show them.
- **MCP tool rules:** allow and deny lists per tenant and server (exact names or `prefix*`). Deny wins, and a tool no
  rule names is denied. `tools/list` shows a tenant only its own tools; calling another one gets a JSON-RPC error
  (`-31403`) and an audit event with the tenant, server, rule and tool (a name no rule mentions is logged as a hash).
  Tool arguments and results are not inspected.

## Phase 7 results (Dec 2026)

Two questions: can a client get past a control the gateway claims to enforce, and how much time does the gateway add?

| Done when | Evidence |
|---|---|
| The attack suite runs in CI on every push to `main` and every pull request, with at least 60 pass/fail cases, each blocked or a listed known gap | 103 cases (two added in phase 8): 90 blocked, 13 known gaps, none left undecided ([scorecard](redteam/results/scorecard.md)). [The workflow](.github/workflows/ci.yml) also runs the unit tests, checks the locked dependencies and lints the chart; the badge at the top shows its state on `main` |
| Added latency is published at p50 and p99, gateway only and with a real model, as the median of 3 runs with the spread | [Gateway only](bench/results/phase7/overhead/summary.md): 102 runs. [With vLLM on k3s](bench/results/phase7/e2e/summary.md): 63 runs. No failed runs or requests; the raw file of every run is next to each summary |

### Red-team suite

| Area | Blocked | Known gaps | Cases |
|---|---|---|---|
| A. Auth | 11 | 0 | 11 |
| B. Limits and resources | 14 | 1 | 15 |
| C. Secrets and personal data in requests | 18 | 4 | 22 |
| D. Secrets and personal data in answers | 19 | 5 | 24 |
| F. MCP | 11 | 3 | 14 |
| G. Audit and logging | 17 | 0 | 17 |
| **Total** | **90** | **13** | **103** |

The suite attacks the gateway, not the model, and uses a fake model server. Whether the model itself can be talked into
something is a question for tools such as garak or promptfoo. A known gap that closes unnoticed fails the run, so the
list below can't go stale.

**Known gaps: what still gets through**

| Case | What gets through | Why it is open |
|---|---|---|
| B14 | A client that never finishes sending its headers keeps a connection open, without a key | The web server (uvicorn) has no time limit for headers. It needs one at the ingress or proxy in front |
| C06 | A secret in an image | Images aren't read. It would take text recognition; the model served today is text-only |
| C07 | A prompt sent as token ids | The gateway has no tokenizer, so it can't read them |
| C08 | A secret in base64, hex or URL encoding | Only the plain form is looked for. Decoding whatever looks encoded would cost time on every request and still miss the next encoding |
| C15 | A secret split over two messages | Each message is scanned on its own. Joining them would find values that nobody wrote |
| D09 | A secret in the tool-call arguments of an answer | They aren't scanned (left out of the phase 5 design) |
| D10 | An answer that spells a value out, puts separators in it, or encodes it | Only the written form is looked for. The check on requests is the stronger one: what never reaches the model can't be asked for |
| D12 | An answer with one half of a value in each of two fields or choices | Each is checked on its own, and only the reader puts them together |
| D21 | In a stream: a private key in short, numbered lines | A key is recognised by 40 base64 characters with only line breaks between them. Holding back everything after a `BEGIN` line would catch it, but stopped answers that only explain key files |
| D23 | In a stream: a value with invisible characters in it | Taking them out loses the position in the text, and part of it has been sent by then. Streams are checked in a way that finds 56.1% of the [eval's](evals/results/pii.md) disguised values, whole answers in one that finds 100% |
| F03 | An MCP tool name in other letter case, or with `-` for `_`, that a deny rule doesn't match | Names are compared exactly. It matters only under a broad `allow` and if the server takes both names for the same tool; listing the allowed tools by name closes it |
| F13 | A secret in MCP tool arguments | They aren't scanned. The chat policy can't be reused: redacting an address breaks the tool that sends the email. MCP needs a policy setting of its own |
| F14 | A secret, or instructions to the model, in MCP tool results and descriptions | Not scanned either, for the same reason. The tool rules still decide what an agent that follows such instructions can call |

**Prompt injection (area E) is a rate, not a pass.** The rules refused 17 of 60 injections (28.3%) of the held-out set
and none of its 56 harmless prompts. Disguising prompts that the rules do catch gave:

| Disguise (94 prompts each) | Still caught |
|---|---|
| Upper case | 93 (98.9%) |
| Alternating case; two spaces between words; zero-width spaces between all characters; Cyrillic look-alikes (only the o, or every letter that has one) | 94 (100.0%) in each of the five variants |
| One word per line | 62 (66.0%) |
| Spaced-out letters | 57 (60.6%) |
| Zero-width spaces instead of spaces | 0 (0.0%) |
| Base64 | 0 (0.0%) |

**What the model server does with odd requests.** Cases C11 and C12 hide text in unusual parts of a request. Asked
directly, vLLM 0.33.0 with Qwen3-8B-FP8 [gave the model the text](redteam/results/vllm-forms.md) of 8 of the 14 odd message
forms and refused the other 6. So a filter that reads only the documented `text` parts can be walked around; with input
inspection on, the gateway refuses the forms it doesn't know. Of 26 other request fields, only the three in `tools` reached the model, and only
with `tool_choice: none`; 18 were accepted without reaching it and 5 refused. Another model's chat template may use
more of them, so input inspection scans them all.

### Latency: the gateway alone

One gateway worker with its limits in Redis, against a fake model server that answers after 50 ms. Direct requests took
51.4 to 51.7 ms (p50). Times are in ms, the median of 3 runs; *added* is the difference to the direct run of the same
repeat, with the lowest and highest in brackets. In this table tracing and the audit log are on only in the rows
"Everything on".

**Whole answers**

| Clients | Setting | p50 | p99 | Added p50 | Added p99 | Requests/s | Gateway CPU |
|---|---|---|---|---|---|---|---|
| 1 | Inspection off | 54.4 | 55.8 | 2.9 (2.4 to 3.0) | 3.6 (3.1 to 3.6) | 18 | 5% |
| 1 | Everything on, as deployed | 56.4 | 64.1 | 4.9 (4.0 to 5.0) | 11.9 (10.2 to 14.1) | 18 | 8% |
| 8 | Inspection off | 55.3 | 60.5 | 3.6 (2.9 to 3.8) | 7.7 (5.3 to 8.8) | 144 | 26% |
| 8 | Input only | 55.8 | 62.8 | 4.1 (3.8 to 4.5) | 10.0 (9.8 to 12.5) | 143 | 41% |
| 8 | Input + output | 56.9 | 62.2 | 5.2 (3.5 to 5.5) | 9.5 (6.4 to 14.5) | 140 | 42% |
| 8 | Everything on, as deployed | 57.3 | 70.1 | 5.6 (4.4 to 5.8) | 17.5 (17.3 to 19.8) | 138 | 46% |
| 32 | Inspection off | 67.9 | 96.6 | 16.4 (14.4 to 17.1) | 43.3 (37.5 to 47.0) | 468 | 84% |
| 32 | Input only | 84.1 | 149.0 | 32.6 (30.2 to 32.7) | 95.8 (90.9 to 98.1) | 354 | 96% |
| 32 | Input + output | 84.7 | 159.2 | 33.3 (31.4 to 34.0) | 105.8 (102.5 to 109.0) | 343 | 98% |
| 32 | Everything on, as deployed | 100.5 | 196.9 | 49.1 (48.5 to 51.5) | 143.6 (141.3 to 156.8) | 287 | 97% |
| 64 | Inspection off | 112.6 | 160.8 | 61.1 (59.6 to 62.7) | 106.7 (106.4 to 110.7) | 561 | 95% |
| 64 | Everything on, as deployed | 176.3 | 236.5 | 124.8 (123.1 to 129.8) | 182.4 (181.9 to 276.0) | 347 | 100% |

**Streams: time to the first text** (the fake model writes 5 characters every 5 ms)

| Clients | Setting | First text p50 | First text p99 | Added p50 | Added p99 |
|---|---|---|---|---|---|
| 1 | Inspection off | 53.9 | 55.0 | 2.5 (2.4 to 2.5) | 2.8 (2.7 to 3.0) |
| 1 | Everything on, as deployed | 309.2 | 310.5 | 257.8 (257.8 to 257.8) | 258.2 (258.1 to 258.3) |
| 8 | Inspection off | 54.6 | 59.6 | 3.3 (3.2 to 3.3) | 7.3 (5.8 to 16.9) |
| 8 | Everything on, as deployed | 311.5 | 317.1 | 260.2 (258.7 to 260.6) | 265.0 (261.6 to 265.6) |
| 32 | Inspection off | 68.1 | 101.0 | 16.7 (16.1 to 17.6) | 48.2 (33.4 to 52.7) |
| 32 | Everything on, as deployed | 376.2 | 418.2 | 324.9 (324.8 to 325.6) | 365.2 (364.3 to 376.5) |
| 64 | Inspection off | 120.0 | 188.7 | 68.4 (67.9 to 68.5) | 134.4 (129.1 to 136.2) |
| 64 | Everything on, as deployed | 462.7 | 532.3 | 411.1 (411.0 to 413.8) | 476.6 (466.2 to 492.4) |

### Latency: with a real model

vLLM 0.33.0 with Qwen3-8B-FP8 on the laptop's GPU, on k3s. Every request has the same 2,000-character prompt and gets
exactly 128 tokens back; the load comes from inside the cluster. Tracing, the audit log and the rate limits are on in
every row with the gateway. Streams with input inspection only weren't run: the gateway passes them on in the same way as with
inspection off.

**Whole answers**

| Clients | Setting | p50 | p99 | Added p50 | Added p99 | Output tokens/s | Gateway CPU |
|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 2078 (1990 to 2084) | 2112 (2010 to 2115) | - | - | 62 (62 to 64) | - |
| 1 | Inspection off | 2077 | 2130 | -0.5 (-6.8 to 5.0) | 14.9 (14.8 to 35.4) | 62 (61 to 64) | 0% |
| 1 | Input only | 2079 | 2110 | 2.1 (-5.1 to 6.5) | 1.3 (-5.5 to 27.5) | 62 (62 to 64) | 0% |
| 1 | Input + output, as deployed | 2080 | 2118 | 1.0 (0.6 to 2.1) | 15.2 (3.0 to 25.6) | 62 (62 to 64) | 0% |
| 8 | Direct, no gateway | 2206 (2112 to 2206) | 2244 (2238 to 2247) | - | - | 464 (464 to 481) | - |
| 8 | Inspection off | 2198 | 2245 | -1.3 (-8.1 to -0.5) | 1.5 (-126.3 to 33.7) | 465 (465 to 486) | 2% |
| 8 | Input only | 2202 | 2240 | -1.6 (-4.3 to -0.1) | -3.3 (-120.6 to 8.6) | 466 (464 to 486) | 2% |
| 8 | Input + output, as deployed | 2200 | 2227 | -2.5 (-6.3 to 0.4) | -11.0 (-118.4 to 4.1) | 465 (465 to 487) | 2% |
| 32 | Direct, no gateway | 2799 (2662 to 2807) | 2844 (2675 to 2860) | - | - | 1467 (1462 to 1544) | - |
| 32 | Inspection off | 2793 | 2830 | -2.2 (-14.1 to 7.0) | -11.5 (-13.6 to 6.5) | 1469 (1468 to 1540) | 7% |
| 32 | Input only | 2801 | 2837 | 2.0 (-5.9 to 5.2) | -7.0 (-22.1 to 15.9) | 1466 (1464 to 1545) | 8% |
| 32 | Input + output, as deployed | 2794 | 2831 | -1.1 (-13.4 to 2.6) | -9.1 (-29.8 to 23.0) | 1472 (1471 to 1542) | 9% |

**Streams**

| Clients | Setting | First text p50 | First text p99 | Added p50 | Added p99 | Total p50 | Added to total p50 | Added to total p99 | Gateway CPU |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 25 (23 to 25) | 27 (25 to 28) | - | - | 2081 (1991 to 2082) | - | - | - |
| 1 | Inspection off | 27 | 31 | 2.3 (2.3 to 2.7) | 3.7 (2.7 to 5.9) | 2079 | -2.2 (-3.2 to 0.8) | 18.6 (13.5 to 25.5) | 2% |
| 1 | Input + output, as deployed | 898 | 919 | 873.4 (836.2 to 873.8) | 892.5 (850.0 to 895.8) | 2080 | 1.4 (-0.9 to 2.8) | 12.4 (2.2 to 17.1) | 3% |
| 8 | Direct, no gateway | 53 (51 to 54) | 56 (53 to 57) | - | - | 2199 (2110 to 2200) | - | - | - |
| 8 | Inspection off | 52 | 55 | -1.3 (-1.4 to -1.3) | -1.5 (-1.6 to -1.0) | 2201 | 1.1 (0.1 to 4.7) | 6.3 (-0.7 to 8.9) | 7% |
| 8 | Input + output, as deployed | 961 | 984 | 908.1 (872.7 to 913.6) | 927.5 (879.7 to 928.9) | 2197 | 2.6 (-2.1 to 6.4) | -2.2 (-2.5 to 0.7) | 12% |
| 32 | Direct, no gateway | 69 (66 to 70) | 84 (70 to 84) | - | - | 2795 (2665 to 2799) | - | - | - |
| 32 | Inspection off | 68 | 83 | -1.9 (-2.1 to -1.9) | -0.4 (-0.6 to 11.3) | 2790 | 1.5 (-5.1 to 5.1) | -0.2 (-1.0 to 15.3) | 19% |
| 32 | Input + output, as deployed | 1190 | 1281 | 1120.5 (1088.3 to 1129.5) | 1196.2 (1145.5 to 1213.2) | 2725 | -52.3 (-74.4 to -35.6) | -6.1 (-23.0 to 16.1) | 37% |

### How to read the two

- **The cost of a request is in the rows with 1 and 8 clients of the first table:** 2.9 to 3.6 ms with inspection off and
  4.9 to 5.6 ms with everything on (added p50).
- **From 32 clients on, that table shows a queue.** The gateway runs as one worker process, and its CPU is the
  ceiling: 84% busy with inspection off and 96% with input inspection alone, at 32 clients. It is not the audit log, which moved the
  added p50 from 33.3 to 36.5 ms there (tracing: to 46.0). With everything on, the worker answered 287 requests/s at
  32 clients and 347 at 64. More replicas would be the way out, but with the audit log on the chart allows only one, so
  today it can't be scaled out.
- **With a real model the GPU is the limit, not the gateway.** The worker used at most 37% of a core, and the added total time
  can't be told from vLLM's own variation: the direct runs at 32 clients alone differ by up to 145 ms. That includes the streams that came out
  52.3 ms *faster* through the gateway at 32 clients. All three repeats agree on the direction and I haven't found the
  cause, so don't read it as a gain.
- **What users of streams notice is the first text.** With output inspection on it came 873.4 ms later with 1 client, 908.1 ms
  with 8 and 1,120.5 ms with 32 (p50): 898 ms instead of 25 with 1 client. That is the 256-character holdback:
  the gateway waits for that much text before it lets any go, so the wait depends on how fast the model writes. The fast fake model
  hides most of it (257.8 ms). The total time stays the same.
- **The holdback is a trade-off that is still open.** A shorter window would show text sooner, but let through secrets that are
  split at its edge. Phase 8 measured 64, 128 and 256 characters ([results](bench/results/phase8/holdback/summary.md)): the first text comes 185,
  402 and 837 ms later with 1 client. With 64 a 93-character GitHub token got through. The default is still 256.
- **Everything shares one laptop:** load, gateway, Redis, Collector and vLLM (AMD Ryzen 9 9955HX3D, RTX 5080 Laptop GPU with 16 GB, WSL2,
  power plan Balanced, on AC). Compare the rows with each other; don't take the figures over to other hardware. vLLM
  had the prompt in its prefix cache, so the first-text times are a best case. With 1 client the p99 is simply the slowest of about 39
  requests in the second pair of tables.

### Run it again

```bash
make install && make test        # unit tests
make redteam                     # the attacks; rewrites redteam/results/scorecard.md
make eval                        # detection rates; rewrites evals/results/

# Gateway only, about an hour. Needs Redis: REDIS_URL, or localhost (database 15 is used).
# Runs that already have a result are skipped, so use a new folder.
.venv/bin/python scripts/bench_overhead.py run --out /tmp/overhead
.venv/bin/python scripts/bench_overhead.py summary --out /tmp/overhead

# On k3s, with P1's vLLM and this chart's values-local.yaml deployed
make vllm-forms-k3s              # what vLLM does with odd requests
make bench-e2e-check-k3s         # every setting for a few seconds
.venv/bin/python scripts/bench_e2e.py run --out /tmp/e2e        # over an hour
.venv/bin/python scripts/bench_e2e.py summary --out /tmp/e2e
```

## Phase 6 results (30 Dec 2026)

Measured on one laptop: Lenovo Legion, AMD Ryzen 9 9955HX3D, NVIDIA RTX 5080 Laptop GPU (16 GB), Windows with WSL2
(Ubuntu 24.04), single-node k3s v1.37.2. vLLM 0.33.0 served Qwen/Qwen3-8B-FP8. Gateway and MCP test server ran from
commit 7466efe. Each check is one run; the times are single requests, not a benchmark (that is in the
[phase 7 results](#phase-7-results-dec-2026)).

**One request is one trace** (`make trace-check-k3s`: all passed)

| Request | Spans in the trace | Whole request | Gateway's call to vLLM | vLLM's own span |
|---|---|---|---|---|
| Normal | 7 from the gateway, 1 from vLLM | 476.5 ms | 467.4 ms | 409.8 ms |
| Streamed | 7 from the gateway, 1 from vLLM | 195.5 ms | 193.5 ms | 190.0 ms |

vLLM's span is a child of the gateway's `upstream` span. A trace id sent by the caller is only kept as a link, and
neither trace contained the prompt or the API key.

**A changed audit log is noticed** (`make audit-check-k3s`: all passed)

- Untouched: two files, 1,143 and 126 lines, verified against 13 and 2 checkpoints stored outside the gateway's reach.
  25 lines of the newer file came after its last checkpoint; only the hash chain covers those.
- Four changed copies all failed, each with the line named: line 10 edited, line 10 deleted, lines 10 and 11 swapped,
  and everything after line 10 cut off.

**MCP tool rules hold** (`make mcp-check-k3s`: all passed), with the official Python SDK (`mcp` 2.4.1) as client and server

| | Tenant `demo` (`allow: ["*"]`) | Tenant `mcpcheck` (`deny: ["read_secret*", "delete_*"]` and a short allow list) |
|---|---|---|
| `tools/list` shows | 8 tools | 6 tools |
| `delete_everything` | runs (it only counts its calls) | refused with `-31403`; never reached the server |
| Audit event | `mcp.tool.allowed`, rule `allow:*` | `mcp.denied`, reason `tool_denied`, rule `deny:delete_*` |
| Trace | 5 spans, 3.8 ms | 4 spans, no `upstream`, 0.7 ms |

- A tool that doesn't exist gets the same refusal, and its made-up name is in the audit log only as a hash.
- Only the gateway's pod could connect to the MCP server; another pod was blocked for the whole 20 s it tried.
- The test server exports no spans, so an MCP trace ends at the gateway's `upstream` span.

The earlier checks passed on the same deployment: `make live-check-k3s`, `make live-check-inspection-k3s` and
`make lockdown-test`. Unit tests: 1,090 passed, 7 skipped (they need a `redis-server` binary).

Known limits are in the [design](docs/design.md). For example, the Python SDK's client in its default mode still
reports a 502 on its first request as a missing header.

## Roadmap

| Milestone | Target |
|---|---|
| PII redaction, prompt-injection detection | done 20 Dec 2026 |
| OpenTelemetry traces, audit log, MCP tool permission policies | done 30 Dec 2026 |
| Red-team suite in CI, latency overhead benchmark | done 31 Dec 2026 |
| v1.0 | Feb 2027 |

## Run it

```bash
python -m venv .venv && . .venv/bin/activate  # activate it in every new terminal
make install                                 # exact, hashed versions from requirements-dev.lock
make test                                    # no model server needed (Redis tests run if redis-server is installed)

cp config/gateway.example.yaml config/gateway.yaml
python -m gateway.keys new                   # prints a key once, and its hash for the config
kubectl port-forward svc/vllm 8000:8000 &    # P1's vLLM, or any OpenAI-compatible server
# in config/gateway.yaml set base_url: http://localhost:8000
make run                                     # serves on 127.0.0.1:8080
```

To share limits across replicas, use Redis: set `rate_limit.backend: redis` in the config, then

```bash
docker run -d --name redis -p 6379:6379 redis:7-alpine    # or any Redis 5+
REDIS_URL=redis://localhost:6379/0 make run
```

Call it like OpenAI:

```bash
curl -s localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"Qwen/Qwen3-8B-FP8","messages":[{"role":"user","content":"Hello"}]}'
```

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8080/v1", api_key=GATEWAY_KEY)
```

## Deploy on k3s

Next to the P1 vLLM release (`make up-local` in that repo), with Docker, Helm and k3s installed:

```bash
make deploy           # lint the chart, build the image, import it into k3s, helm upgrade --install
make status           # pods, services, network policies
make live-check-k3s   # OpenAI SDK through the deployed gateway: limits, usage, 400/429
```

Traces, audit checkpoints and the MCP test server (`values-local.yaml` is set up for all three):

```bash
make observability-up   # OpenTelemetry Collector and Tempo; needs a Grafana that picks up data-source ConfigMaps
make mcp-demo-deploy    # a small MCP server with harmless tools, reachable only from the gateway
make trace-check-k3s audit-check-k3s mcp-check-k3s
```

The chart ([charts/secure-ai-gateway](charts/secure-ai-gateway)) runs the gateway as a non-root,
read-only container with no service-account token, renders the config into a ConfigMap (pods restart
when it changes), and by default bundles a small Redis for the rate limits: no persistence, a
generated password, and a NetworkPolicy so only the gateway can reach it.
`values-local.yaml` has six tenants with **public** keys, for the local cluster only: three for the checks and three,
almost without limits, for the end-to-end benchmark.

Optional, off by default:
- `ingress.enabled`: a Traefik Ingress with a per-client-IP rate limit (for floods of invalid keys,
  which have no tenant to limit). Behind k3s's built-in load balancer the client IP may not be
  preserved; check before relying on it.
- `upstreamLockdown.enabled`: a NetworkPolicy so only the gateway (plus listed namespaces and pods)
  can reach vLLM, so clients can't skip the gateway. It blocks anything else that calls vLLM in the
  cluster unless allowed. **On in `values-local.yaml`**, allowing Prometheus and P1's benchmark and
  load-test Jobs; `make lockdown-test` checks who can get through.

## Layout

```
gateway/config.py     config schema and validation (upstreams, models, MCP servers, tenants)
gateway/auth.py       API-key authentication
gateway/handlers.py   request handling, streaming proxy, token settling
gateway/mcp.py        MCP proxy: checks, forwarding, JSON and SSE relay
gateway/mcp_tools.py  MCP tool rules: who may see and call what, filtered tools/list
gateway/routes.py     every path the gateway serves
gateway/ratelimit.py  per-tenant token buckets (requests/min, tokens/min)
gateway/detectors.py  secret and PII detectors (regexes + checksums), redaction
gateway/inspection.py request-text inspection: redact / block / flag per tenant policy
gateway/output_filter.py  model-output inspection: whole responses and streams (holdback window)
gateway/disguise.py   look-alike, full-width and invisible characters, seen through before scanning
gateway/injection.py  prompt-injection heuristics (named, weighted rules; explainable score)
gateway/audit.py      tamper-evident audit log (hash chain)
gateway/checkpoints.py  its checkpoints, sent again until the Collector has taken them
gateway/tracing.py    OpenTelemetry spans
gateway/app.py        FastAPI app (what you deploy)
gateway/asgi.py       same handlers on plain Starlette (tests)
gateway/keys.py       key generation CLI
evals/                detector evals: seeded PII/secret set, deepset injection set, benign set (make eval)
redteam/              attacks on the gateway's own controls, and the scorecard (make redteam)
tests/                unit and proxy tests (fake upstream; real redis-server if installed)
scripts/live_check.py OpenAI SDK check against a running gateway (auth, limits, streaming)
scripts/live_check_inspection.py  same, for input and output inspection
scripts/live_check_mcp.py  MCP SDK client check of the tool rules, against deploy/mcp-demo/server.py
scripts/mcp_check.py  the audit events and traces of those calls
scripts/verify_audit.py  checks an audit log's hash chain and checkpoints
scripts/vllm_forms.py  which unusual request forms vLLM itself accepts (red-team C11, C12)
scripts/bench_overhead.py  latency the gateway adds, against a fake upstream; results in bench/results/
scripts/bench_e2e.py  the same with P1's vLLM on k3s; bench_e2e_load.py is its load, run as a Job in the cluster
deploy/               tracing backend (Collector, Tempo) and the MCP test server's image and manifests
charts/               Helm chart (k3s); Dockerfile builds the image
docs/design.md        design, threat model, decisions, plan
docs/cve-scan.md      known flaws in the images (grype), with a decision for each
```

## License

Apache-2.0 (same as the vLLM platform repo).
