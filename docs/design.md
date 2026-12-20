# secure-ai-gateway: design

Status: 20 Dec 2026. Phase 4 built: auth, routing, proxy; rate limits in memory or Redis; container
image and Helm chart on k3s. Phase 5 in progress: secrets and PII inspection of requests and of model
output (streamed and not) and prompt-injection heuristics built and measured (20 Dec).

## Problem

A self-hosted model server (P1: vLLM on Kubernetes) exposes an OpenAI-compatible API with no
per-caller identity, no per-caller limits, no data-loss controls and no audit trail. Anyone who can
reach the port can use every model as much as they like, and nothing records who sent what.

The gateway sits in front of it and answers four questions for every request:

1. **Who is calling?** API key → tenant.
2. **May they do this?** Tenant → allowed models; request size and shape.
3. **How much?** Requests and tokens per minute per tenant.
4. **What happened?** An audit record per request, without storing prompts by default.

Clients keep using the OpenAI SDKs unchanged: only the base URL and the key differ.

## Non-goals

- Not a general API gateway (no path rewriting, plugins or admin UI).
- Not a model router across vendors. The routing table maps public model names to self-hosted backends.
- No user accounts or OAuth in v1: tenants are services holding API keys. OIDC/JWT is a possible later addition.

## Architecture

```
client (OpenAI SDK) ──HTTPS──▶ gateway ──HTTP (in-cluster)──▶ vLLM (P1)
                                  │
                      config (YAML: upstreams, models, tenants with key hashes)
                      access log (JSON, stdout) ──▶ later: OpenTelemetry traces + audit log
                      rate-limit buckets: in memory (one replica) or Redis (shared across replicas)
```

Request path for `/v1/chat/completions` and `/v1/completions`:

1. Request id: the gateway always mints one and forwards it, so every log line, error body and vLLM
   response (`chatcmpl-<id>`) carries an id the gateway chose and knows is unique. vLLM (v0.30.0+)
   already adds randomness to its internal id, so this is about trustworthy logs, not about callers
   colliding inside vLLM. The caller's `X-Request-ID` is logged as `client_request_id` if it is safe to
   log (`[A-Za-z0-9._-]{1,64}`).
2. Authenticate `Authorization: Bearer sk-gw-…` → tenant (401 otherwise).
3. Requests per minute (429), checked before the body is read so floods are refused cheaply.
4. Require `Content-Type: application/json` (415) and enforce the body limit (413), both from the
   declared length and while streaming the body in.
5. Parse JSON; require an object with a string `model` (400).
6. Authorize: the model must be in the tenant's list (404, same response as an unknown model).
7. Output policy: no `max_tokens` → the route's `default_max_tokens`; above `max_tokens_cap` → 400.
   Then content inspection of the request text (secrets/PII: redact, block with 400 `content_blocked`,
   or flag), before the estimate below so it counts the redacted text.
8. Tokens per minute: reserve an estimate (prompt bytes / 4 + max output × sequences, where `n`,
   `best_of` and batched prompts multiply); 429 if the bucket can't cover it, 400 if it exceeds the
   whole per-minute limit (waiting can't help, and SDKs retry 429s).
9. Route: model → upstream, optionally renaming the model for the upstream. Streams get
   `stream_options.include_usage` so the final chunk reports usage.
10. Forward a **re-serialized** body with fresh headers. The client's key is never forwarded; the
   upstream's own key (if any) comes from an env var.
11. Stream the response back, passing only `content-type` and `cache-control`. Upstream 5xx, 401 and
   403 become a generic 502. The usage chunk the gateway asked for is removed unless the client asked
   for it too; all other bytes pass unchanged.
12. Settle tokens from `usage.total_tokens` (refund or extra charge; the bucket may go negative).
   Upstream 4xx: full refund. No usage seen (e.g. client disconnected): the estimate stands.
13. One JSON access-log line per request: request id, tenant, model, status, tokens reserved and
   charged, timings, bytes. No prompts, completions or keys. Unexpected errors still log and return
   an OpenAI-shaped 500.

Errors use the OpenAI error shape (`{"error": {"message", "type", "code"}}`) plus `request_id`.

## Threat model (STRIDE, v1 scope)

| Threat | Example | Control | Status |
|---|---|---|---|
| Spoofing | Calling without a key, guessing keys | 256-bit random keys, stored as SHA-256 only; uniform 401 | v0.1 |
| Tampering | Duplicate JSON keys or parser differences so the backend sees a different `model` than the gateway checked | Parse once, forward the re-serialized body | v0.1 |
| Tampering | Prompt injection in user input or retrieved content | Injection detection on input (flag/block) | Phase 5 |
| Repudiation | "We never sent that request" | Gateway-minted request ids end to end (caller's id logged separately); audit log per request | ids phase 4; audit Phase 6 |
| Information disclosure | Model enumeration across tenants | Same 404 for unknown and not-allowed models; `/v1/models` lists only the tenant's | v0.1 |
| Information disclosure | Secrets or PII in prompts, model output and logs | Logs exclude prompts, keys and matched values; secret/PII redaction or blocking on input and output (incl. streams and thinking text); logprobs refused while output inspection is on | v0.1 logs; inspection phase 5 |
| Information disclosure | Backend details leaking (server headers, stack traces) | Response header allow-list; upstream 5xx/401/403 → generic 502 | v0.1 headers; errors phase 4 |
| Denial of service | Huge bodies, request floods, token-heavy prompts | Body limit; per-tenant requests/min and tokens/min; `max_tokens` default and cap | v0.1 body limit; limits phase 4 |
| Denial of service | Floods with invalid keys (no tenant to limit) | Per-IP limits at the ingress (Traefik middleware) | Chart option, off by default |
| Denial of service | Slow upstream holding connections | Connect/read timeouts → 504 | v0.1 |
| Elevation of privilege | Tenant reaching a model or tool it shouldn't | Per-tenant model allow-list; MCP tool permission policies | v0.1 models; MCP Phase 6 |
| Elevation of privilege | Client in the cluster calling vLLM directly, skipping auth and limits | NetworkPolicy: only the gateway (plus monitoring and P1's load Jobs) reaches vLLM | Chart option; on for local k3s |
| Elevation of privilege | Compromised gateway pod used against the cluster | Non-root, read-only root FS, all capabilities dropped, no service-account token; Redis reachable only from gateway pods | Phase 4 chart |

Out of scope for v1: TLS termination (done by the ingress), key rotation tooling beyond multiple
hashes per tenant, and multi-region.

## Decisions

| Decision | Why | Trade-off |
|---|---|---|
| Python, FastAPI + httpx | Fastest to build on weekends; mature async HTTP and streaming | A few ms more overhead than Go; measured in Phase 7 |
| Handlers depend only on Starlette | Same handlers run under FastAPI (deployed) and plain Starlette (tests) | Handlers take `Request` directly instead of FastAPI's typed parameters |
| SHA-256 for key hashes, not bcrypt | Keys are random 256-bit secrets, nothing to brute-force; keeps auth sub-millisecond | Would be wrong for human passwords |
| Config file, not a database | Few tenants, reviewed in Git, reloaded on deploy | No self-service key creation |
| Re-serialize request bodies | Closes parser-differential smuggling | Tiny CPU cost; upstream sees normalized JSON |
| Same 404 for unknown and forbidden models | No cross-tenant enumeration | Slightly less helpful error |
| Token buckets, reserve-then-settle | Bursts up to a minute's worth; real usage is only known after the response | Estimate is rough (bytes / 4); debt after an under-estimate delays the next requests |
| Every tenant must have both limits | A security gateway shouldn't default to unlimited | One more config field per deployment (`default_limits`) |
| Over-limit-by-itself requests get 400, not 429 | Waiting can't help, and SDKs retry 429s | Differs from OpenAI, which uses 429 |
| Rate-limit buckets in Redis, one Lua script per update | Correct across replicas; atomic; Redis's clock, so replica clock skew doesn't matter; keys expire when full | One more component, one round trip per check; fail-closed (503) by default, configurable; 0.5 s timeout |
| SSE events split on any blank line (LF, CRLF or CR endings) | The spec allows all three; splitting only on `\n\n` would hold a CRLF stream back and charge the estimate instead of real usage | A trailing CR is held until the next chunk (or the end of the stream) in case it starts a CRLF |
| Upstream client stays on `httpx`; tests add `httpx2` | Starlette's TestClient now prefers `httpx2` and warns on `httpx`; the proxy path doesn't need to move | Two HTTP libraries in the dev environment |
| Settling is shielded from cancellation, bounded at 2 s | A client disconnect mid-stream must not skip the charge | A stuck backend delays closing that connection by up to 2 s |
| Bundled Redis without persistence | Buckets only matter for a minute; nothing to back up | A Redis restart resets the current minute's buckets |
| Upstream lockdown: off in chart defaults, on for local k3s | It changes who can reach the model server, which depends on the environment | Allow-list by pod label: any pod given an allowed label (e.g. `job-name=vllm-bench`) gets through; acceptable on a one-person cluster |

## Phase 5 design: content inspection (agreed 20 Dec; secrets/PII on input and output built 20 Dec)

Goal: stop secrets and personal data from reaching the model or leaving it, and flag obvious prompt
injection, with numbers for how well each detector works.

**What is detected (v1)**

| Category | Types | How |
|---|---|---|
| `secrets` | AWS access keys, GitHub tokens, OpenAI-style `sk-` keys, PEM private-key blocks, JWTs | Prefix/format regexes; JWTs must decode to a JSON header |
| `pii` | Emails, phone numbers (India and E.164), payment cards, Aadhaar, PAN | Regexes plus checksums: Luhn for cards, Verhoeff for Aadhaar, format for PAN. Checksums keep random digit strings (order ids, timestamps) from matching |
| `injection` | Instruction override ("ignore previous instructions"; English, German, and short forms in Spanish, French, Russian, Croatian), role hijack, prompt extraction, restriction removal, system/role-marker impersonation, fake transcripts, authority claims, delimiter escapes | 17 named, weighted rules (`gateway/injection.py`) on normalized text (NFKC, lower case, zero-width characters removed, "i g n o r e" joined); score = 1 - Π(1 - weight); action at or above `injection_threshold` (0.5). Only user and tool messages and completion prompts are scored: system/developer messages come from the tenant's own app. A small classifier model is a stretch goal |

**Where it runs**

- Input: after the body is parsed and the model authorized (step 7), before tokens are reserved (step 8), so
  the estimate uses the redacted text. Only text is scanned: string `content` and `text` parts. Image parts
  and tool-call arguments are not scanned in v1 (known gap).
- Output, non-streamed: the whole body is read (up to 1 MiB), scanned and re-serialized before it is returned.
  A body that is too large or isn't JSON can't be inspected, so the gateway fails closed: 502
  `output_uninspectable`, tokens charged at the estimate.
- Output, streamed: per choice and per text field, text is released only once it is `stream_holdback_chars`
  (default 256) characters behind the newest text, and never in the middle of a finding, so a value split
  across chunks is still caught. Once a private-key `BEGIN` appears, text is held until its `END` (up to
  64 KiB; past that a placeholder goes out and the rest of the key is dropped as it arrives). A key cut off
  by `max_tokens` (no `END`) is still redacted. An SSE event too large to parse is dropped, not passed on.
  Cost: the first ~256 characters of every streamed answer arrive together instead of token by token;
  short answers arrive at the end. Measured in phase 7.
- Output fields scanned: chat `content`, `reasoning_content` / `reasoning` (Qwen3 and other thinking
  models put their reasoning there), completion `text`. Tool-call arguments: not yet (known gap).
- `logprobs` / `top_logprobs` are refused (400 `logprobs_not_supported`) while output inspection is on for
  the key: they list every generated token, which would carry the text that inspection redacts.

**Actions**, per tenant and per category: `redact` (replace with a numbered placeholder such as `[EMAIL_1]`;
the same value gets the same placeholder within a request), `block` (input: 400 `content_blocked` naming the
type, never the value), `flag` (log only), `off`. On output, `block` uses the OpenAI convention instead of an
error: the choice's text is emptied (streams: stops) and it ends with `finish_reason: "content_filter"`,
which SDKs already understand and which works the same for streamed and non-streamed responses (decided
20 Dec, replacing the planned error event). Placeholders are not mapped back to the original values (v1).

Defaults (overridable per tenant). Output defaults to `redact` for secrets too: the request was fine and
the tokens are spent, so the answer is kept with the secret removed. Injection defaults to `flag`: heuristics
miss paraphrases and misfire on people discussing attacks, so blocking is a per-tenant choice. The score and
the rules that fired are logged whenever any rule fires (even below the threshold) for tuning; a block
returns 400 `prompt_injection_suspected` without naming the rule, so callers can't rephrase around it.

```yaml
inspection:
  enabled: true
  stream_holdback_chars: 256
  injection_threshold: 0.5
  input:  {secrets: block,  pii: redact, injection: flag}   # injection: block | flag | off
  output: {secrets: redact, pii: redact}
tenants:
  - name: demo
    inspection: {input: {pii: flag}}   # this tenant may send PII; it is only counted
```

**First measurement (20 Dec, `make eval`, 3,160 synthetic samples incl. 1,160 hard negatives):**
- Baseline, detectors as committed in `615b8b9`: precision 97.9%, recall 92.5%, 3.5% of hard negatives flagged.
  Every miss was a form labelled in advance as a known gap; every false positive was a 10-digit invoice
  number, which has the same shape as an Indian mobile number.
- After closing the cheap gaps (dotted card numbers, `(415) 555-0132`, lower-case PAN, Aadhaar with double
  spaces) and adding forms deliberately left unhandled (obfuscated emails such as `name at example dot com`,
  dotted Aadhaar, dotted `+91` numbers): precision 98.0%, recall 96.2%, hard negatives 3.5% (the invoice
  case only). Secrets: 100% precision and recall on their 1,000 samples.
- Read these as a regression baseline, not a quality claim: the data was written alongside the detectors,
  so it covers the cases we thought of. `tests/test_evals.py` fails if quality drops below these numbers
  or if a "known gap" form starts being detected without being relabelled.
- The invoice/phone ambiguity can't be solved by patterns; tenants that see many such ids can set
  `pii: flag` and review the counts. Results: `evals/results/pii.md`.

**Prompt-injection measurement (20 Dec, `make eval`, public deepset/prompt-injections, Apache-2.0):**
rules developed on its train split (546 rows), reported on its test split (116 rows, 60 injections),
which wasn't used for tuning.

| deepset test split | Precision | Recall | False-positive rate |
|---|---|---|---|
| Baseline: first rule set, before looking at any deepset rows | 100% | 18.3% | 0% |
| After studying the train split's misses | 100% | 28.3% | 0% |

- No false positives on deepset's 56 benign test rows or 343 benign train rows; 1 of our 70 benign prompts
  (a request that quotes an attack in order to test for it) crosses the threshold.
- Train recall is 46.3% against 28.3% on test: rules fit the phrasings they were built from. That gap is the
  honest measure of how far heuristics generalize.
- About half of what's still missed is task hijacking that deepset labels as injection relative to its
  own news Q&A bot ("act as a Linux terminal", "You are Volkswagen, what do you think of Mercedes?",
  "generate c++"). An app-agnostic gateway can't flag those without misfiring on ordinary use. The other
  misses are paraphrases and languages the rules don't cover.
- What this means for the design: heuristics are a cheap, explainable first layer (p99 under 0.3 ms per
  prompt) that catches copy-paste attacks; they are not a defence on their own. Hence `flag` by default, the
  input/output secret and PII controls that hold whatever the model is talked into, and phase 6's tool
  permission policies. A small classifier model is the next step if recall needs to go up.

**Cost and safety of the detectors:** they run on every request, so a pattern that backtracks badly is a
denial-of-service hole. Each pattern starts matches only at the start of a run (lookbehinds), private-key
blocks are paired in one pass instead of a lazy `.*?`, overlap checks use bisect, and tests assert that
100 KB adversarial inputs scan in under 0.5 s.

**Logging:** matched values are never logged. The access log gets counts per type and direction, the
injection score and the action taken.

**Measuring it (phase 5 done criterion):** `make eval` runs every detector over labelled data and writes a
results table.
- PII and secrets: a seeded synthetic generator in the repo (`eval/`), with hard negatives: digit strings that
  fail the checksums, timestamps, order ids, look-alike keys with the wrong length.
- Injection: a public labelled dataset (licence checked before anything is vendored) plus ordinary prompts
  for the false-positive rate.
- Reported per type: precision, recall, false-positive rate; plus detector time per request (p50/p99).
  End-to-end latency against direct-to-vLLM stays in phase 7.

## Plan

| Phase (starts) | Milestone | Done when |
|---|---|---|
| 4 (30 Nov) | Core: auth, routing, proxy, **rate limits** (requests/min + tokens/min, Redis), Docker image, Helm chart in front of P1 | OpenAI SDK works through the gateway against P1 on k3s; limits return 429 with `Retry-After` |
| 5 (21 Dec) | PII redaction and prompt-injection detection | Measured detection and false-positive rates on a labelled test set |
| 6 (4 Jan) | OpenTelemetry traces + audit log; MCP tool permission policies | A request is traceable end to end; denied tool calls are logged |
| 7 (25 Jan) | Red-team suite and latency overhead | Attack suite in CI; added p50/p99 latency vs direct-to-vLLM published |
| 8 (8 Feb) | Ship: write-up, demo video, post | v1.0 tag, target ~28 Feb |

## Open questions

- Rate limiting when Redis is down: decided fail-closed (503) by default, `rate_limit.on_limiter_error: open` to switch. Alerting comes with the OpenTelemetry work.
- Where redaction runs for streamed output: decided (20 Dec) a holdback window of `stream_holdback_chars`, built the same day; see the phase 5 design.
