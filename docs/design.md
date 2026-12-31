# secure-ai-gateway: design

Status: 31 Dec 2026. Phase 4 built: auth, routing, proxy; rate limits in memory or Redis; container
image and Helm chart on k3s. Phase 5 done 20 Dec: secrets and PII inspection of requests and of model
output (streamed and not) and prompt-injection heuristics, built and measured. Phase 6 done 30 Dec: gateway
tracing, the tamper-evident audit log and the MCP proxy with tool permission rules, built and deployed; all three
done criteria pass on k3s. Phase 7 done 31 Dec: the red-team suite runs in CI, and the added latency is measured alone and with P1's vLLM.
Phase 8 built 31 Dec: hardening, documentation, quickstart, demo script and version 1.0.0, tagged and released the same day. The demo video was dropped; the post is still open.
Results of every phase: [history.md](history.md). The red-team suite has 103 pass/fail cases: 90 blocked, 13 known gaps.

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
                      access log (JSON, stdout)
                      traces (OTLP/HTTP, optional) ──▶ OpenTelemetry Collector ──▶ Tempo
                      audit log, checkpoints -> Collector
                      rate-limit buckets: in memory (one replica) or Redis (shared across replicas)
```

Request path for `/v1/chat/completions` and `/v1/completions`:

1. Request id: the gateway always mints one and forwards it, so every log line, error body and vLLM
   response (`chatcmpl-<id>`) carries an id the gateway chose and knows is unique. vLLM (v0.30.0+)
   already adds randomness to its internal id, so this is about trustworthy logs, not about callers
   colliding inside vLLM. The caller's `X-Request-ID` is logged as it is (`client_request_id`) only if it is
   a UUID (8-4-4-4-12) or a ULID. Any other one can hold a key or personal data, so the logs get
   `caller_request_id_sha256` (the first 12 hex characters) and `caller_request_id_length`: enough to find a request
   by an id that is already known. The access log, the audit log and the `gateway.request` span carry the same.
2. Authenticate `Authorization: Bearer sk-gw-…` → tenant (401 otherwise).
3. Requests per minute (429), checked before the body is read so floods are refused cheaply.
4. Require `Content-Type: application/json` (415) and enforce the body limit (413), both from the
   declared length and while streaming the body in. The whole body must arrive within
   `limits.body_read_timeout_seconds` (default 30), or the caller gets 408 `body_read_timeout` and the connection is
   closed. It is one deadline for the whole body, so sending it a byte at a time doesn't extend it.
   Every answer sent before the body has been read (401, 403, 404, 413, 415, 429 and so on) carries `Connection: close`
   (`gateway/early_answers.py`). The rest of the body is read and thrown away first, for up to 1 s or 4 MB: closing at
   once made clients lose the answer (31 Dec, loopback: 3 of 20 requests with a 1 MB body, 8 of 20 with 20 MB; with the
   wait 0 of 100 at each size). The 408 closes at once. A rate-limited client therefore reconnects for its next request.
5. Parse JSON; require an object with a string `model` (400). Numbers with more digits, or nesting deeper, than
   Python's parser accepts are also a 400.
6. Authorize: the model must be in the tenant's list (404, same response as an unknown model).
7. Output policy: no `max_tokens` → the route's `default_max_tokens`; above `max_tokens_cap` → 400.
   Then content inspection of the request text (secrets/PII: redact, block with 400 `content_blocked`,
   or flag), before the estimate below so it counts the redacted text. Content parts that can't be inspected are a
   400 `unsupported_content_part`.
8. Tokens per minute: reserve an estimate (prompt bytes / 4 + max output × sequences, where `n`,
   `best_of` and batched prompts multiply); 429 if the bucket can't cover it, 400 if it exceeds the
   whole per-minute limit (waiting can't help, and SDKs retry 429s).
9. Route: model → upstream, optionally renaming the model for the upstream. Streams get
   `stream_options.include_usage` so the final chunk reports usage.
10. Forward a **re-serialized** body with fresh headers. The client's key is never forwarded; the
   upstream's own key (if any) comes from an env var. `Accept` is passed on byte for byte.
11. Stream the response back, passing only `content-type` and `cache-control`. Upstream 5xx, 401 and
   403 become a generic 502. The usage chunk the gateway asked for is removed unless the client asked
   for it too; all other bytes pass unchanged, unless output inspection is on: then every event is written anew.
12. Settle tokens from `usage.total_tokens` (refund or extra charge; the bucket may go negative).
   Upstream 4xx, or an error before the request was sent: full refund. No usage seen (e.g. client
   disconnected): the estimate stands. This runs once per request, however the response ends (see
   "Clients that leave early").
13. One JSON access-log line per request: request id, tenant, model, status, tokens reserved and
   charged, timings, bytes. No prompts, completions or keys. Unexpected errors still log and return
   an OpenAI-shaped 500. With tracing on, the line and the response (`x-trace-id`) carry the trace id.
   If the client left before its response had been relayed, the line has `outcome: client_disconnected`.

Errors use the OpenAI error shape (`{"error": {"message", "type", "code"}}`) plus `request_id`.

### Clients that leave early

**The bug (in the code from 28 Nov, fixed 30 Dec).** Settling, the access-log line and, later, the end of the
trace sat in the `finally` of the generator that relays the upstream's body. If the client was gone before
the first byte, that generator was never started, so none of it ran: no log line, no settlement (the
estimate stayed charged) and no finished trace. A client that left mid-stream while a write was waiting
was logged only when Python discarded the generator. Before the fix this was reproduced by driving the app as an ASGI
server would, with a `send` that waits or fails. It was not reproduced on real uvicorn, which this gateway runs on: three
early-leave timings and a connection with unread pipelined responses each left their log lines. Those lines
said `status: 200` with nothing to show that the client had left.

**Now.** One finish step (settle, log, end the trace, close the upstream) runs exactly once, shielded from
cancellation. The relay calls it, the response's background task calls it, and so does a `finally` around the whole
response, because Starlette skips the background task when `send` fails (servers with ASGI spec 2.4 or later).
The access log and `gateway.request` record `client_disconnected`; `status` is what
was sent, or 499 (nginx's "client closed request", only ever logged) if the client left before any response:
while still uploading its request (before: a 500 `internal_error`), before the response headers went out, or
before an inspected answer. The upstream's own status is then in `upstream_status`.

**While the model works on a non-streamed answer (31 Dec, B11).** Until then the gateway waited for the answer, so a client
could ask for a long one, hang up and ask again, with the model still busy. Now the gateway listens for the disconnect while
it waits for the upstream (and, with output inspection, while it reads the answer). If the client leaves first, it closes the
upstream request. vLLM 0.33.0 stops generating when its own client disconnects (read in its source; the red-team case counts
the steps of a fake model server). The estimate is charged, because the tokens generated so far aren't known, and the audit
log and the access log get status 499 and `client_disconnected`. An answer that is complete before the client leaves is
charged at its real usage, as before. The same holds for MCP requests (B16): the request to the MCP server is closed and a
tool call gets `tool_outcome: unknown`. The gateway can't tell whether the tool already did its work, and a server that ignores
the disconnect runs on.

## Threat model (STRIDE, v1 scope)

| Threat | Example | Control | Status |
|---|---|---|---|
| Spoofing | Calling without a key, guessing keys | 256-bit random keys, stored as SHA-256 only; uniform 401 | v0.1 |
| Tampering | Duplicate JSON keys or parser differences so the backend sees a different `model` than the gateway checked | Parse once, forward the re-serialized body | v0.1 |
| Tampering | Prompt injection in user input or retrieved content | Injection detection on input (flag/block) | Phase 5 |
| Repudiation | "We never sent that request" | Gateway-minted request ids end to end (caller's id logged separately); tamper-evident audit log per request | ids phase 4; audit phase 6 |
| Information disclosure | Model enumeration across tenants | Same 404 for unknown and not-allowed models; `/v1/models` lists only the tenant's | v0.1 |
| Information disclosure | Secrets or PII in prompts, model output and logs | Logs exclude prompts, keys and matched values; secret/PII redaction or blocking on input and output (incl. streams and thinking text); logprobs refused while output inspection is on | v0.1 logs; inspection phase 5 |
| Information disclosure | Backend details leaking (server headers, stack traces) | Response header allow-list; upstream 5xx/401/403 → generic 502 | v0.1 headers; errors phase 4 |
| Denial of service | Huge bodies, request floods, token-heavy prompts | Body limit; per-tenant requests/min and tokens/min; `max_tokens` default and cap | v0.1 body limit; limits phase 4 |
| Denial of service | Floods with invalid keys (no tenant to limit) | Per-IP limits at the ingress (Traefik middleware) | Chart option, off by default |
| Denial of service | Filling the audit volume with refused requests or model lists, so the gateway fails closed | Repeated refusals and model lists are counted, not written one by one; alerts on free space; per-IP limits at the ingress; `on_write_error: open` | Phase 7. Open: no rotation |
| Denial of service | Uploads that never finish, or trickle in | One deadline for the whole body → 408, connection closed; answers sent before the end of the body close the connection too. Not covered: headers that never finish (needs a timeout at the ingress or proxy) | Phase 7 |
| Denial of service | Slow upstream holding connections | Connect/read timeouts → 504 | v0.1 |
| Elevation of privilege | Tenant reaching a model or tool it shouldn't | Per-tenant model allow-list; MCP permission policies per server, method and tool | v0.1 models; MCP servers, methods and tools built in Phase 6 |
| Tampering | MCP headers that name one tool while the body calls another | Headers must match the body; the ones sent on are rebuilt from the body | Phase 6 |
| Spoofing | A web page in a user's browser calling the MCP endpoint (DNS rebinding) | `Origin` checked before anything else, against a list that is empty by default | Phase 6 |
| Elevation of privilege | Client in the cluster calling vLLM directly, skipping auth and limits | NetworkPolicy: only the gateway (plus monitoring and P1's load Jobs) reaches vLLM | Chart option; on for local k3s |
| Elevation of privilege | Compromised gateway pod used against the cluster | Non-root, read-only root FS, all capabilities dropped, no service-account token; Redis reachable only from gateway pods | Phase 4 chart |

Out of scope for v1: TLS termination (done by the ingress), key rotation tooling beyond multiple
hashes per tenant, and multi-region.

## Decisions

| Decision | Why | Trade-off |
|---|---|---|
| Python, FastAPI + httpx | Fastest to build on weekends; mature async HTTP and streaming | Overhead measured in phase 7: 4.9 ms added to the p50 with everything on and 1 client; with a fast fake model, one worker is at its limit from 32 clients on. Not compared with Go |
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
| A request is finished by one step that runs once, called from the relay, the background task and a `finally` around the response | Each of the three is skipped on some disconnect path; together they cover all of them | The step must be safe to call more than once |
| Hashed lock files; the image installs with `--require-hashes` and copies the gateway in | Tests and image run the same package versions (before 30 Dec they didn't: FastAPI 0.165.0 and 0.170.4), and a changed package file is refused | Updates are a deliberate `make lock UPGRADE=1`; the Python patch version can still differ between a laptop and the image. The base image is pinned by digest, so its fixes also wait for an edit |
| Bundled Redis without persistence | Buckets only matter for a minute; nothing to back up | A Redis restart resets the current minute's buckets |
| Upstream lockdown: off in chart defaults, on for local k3s | It changes who can reach the model server, which depends on the environment | Allow-list by pod label: any pod given an allowed label (e.g. `job-name=vllm-bench`) gets through; acceptable on a one-person cluster |
| Client `traceparent` becomes a span link, not the parent | Callers can't graft gateway spans onto other traces or force sampling | The client's trace and the gateway's trace are two traces joined by a link |
| Tracing never blocks requests (async export, drop on failure) | Observability must not cause outages | Spans can be lost while the collector is down; the audit log is the record |
| Audit log separate from the access log, hash-chained, checkpoints through the Collector to a file on its own volume | Edits, deletions and reordering are detectable; checkpoints live where the gateway can't rewrite them | A second sink to run; a chain per instance, so verification is per instance |
| Audit write failure fails closed (503), configurable | A security gateway that silently stops auditing is worse than one that stops serving | An audit-volume problem becomes an outage unless switched to `open` |
| MCP 2026-07-28 only | Stateless (any replica), header mirroring built for gateways, current SDKs speak it | Older session-based clients are refused until a compatibility layer is built |
| MCP header–body mismatch → 400 `-32020` | Same parser-differential class as duplicate JSON keys | Strict clients only; matches the spec's server rule |
| Missing MCP version header → `-32020`, not `-32022` | The spec's rule for a server without support for older clients; the error names 2026-07-28 | An older client's `initialize` gets a header error instead of a version error |
| MCP `Origin` checked before the API key | DNS-rebinding protection has to hold for every request, whoever sends it | Refused origins have no tenant in the audit log |
| MCP default-deny on methods and tools | A new upstream tool shouldn't become available to every tenant automatically | Each tool must be listed per tenant and server (prefix patterns keep it short) |
| `tools/call` is a default method, tools are not | Every tool is denied until a rule allows it, so the method alone opens nothing (it was left out until the rules existed) | A tenant with a server and no tool rules sees an empty list |
| Denied MCP method → 404 `-32601` | The spec's answer for a method that doesn't exist, so callers can't tell the two apart | Less helpful to someone whose config is wrong (the audit log has the reason) |
| Denied tool call = JSON-RPC error inside HTTP 200 | MCP clients show it as a tool error the agent can handle | Not visible as an HTTP error code in plain access logs (the audit log has it) |
| The code of that error is `-31403` | The spec wants new codes outside `-32768` to `-32000`. None of the official SDKs uses this one (read 30 Dec: Python `mcp` 2.4.1, TypeScript `core`/`client`/`server` 2.6.0 and `sdk` 1.32.3). Outside the range Python uses `-32800` and `0`; TypeScript 1.x puts HTTP statuses in `error.code`, so a plain `403` could be misread | A number only this gateway's documentation explains |
| All gateway errors on `/mcp` are JSON-RPC errors, code `-31000` minus the HTTP status | SDK clients show the code and text of a JSON-RPC error but hide the HTTP status and any other body | `-31403` means two things, a denied tool (HTTP 200) and a refused `Origin` (HTTP 403, with `data`); `/mcp` and chat have different error bodies |
| Filtered `tools/list` answers are always `cacheScope: private` | A shared cache may give a `public` result to any caller, so one tenant could get another's list | Shared caches can't help, even for tenants with the same rules |
| A denied tool is named in the logs only if a rule for that server matches it | The caller chose the name, so it can hold anything. Names an operator configured are the ones worth reading | Other names are a 12-character hash and a length, to compare with a suspected name. A broad pattern (`*` for any tenant) matches, and so logs, every valid name |

## Phase 5 design: content inspection (agreed 20 Dec; secrets/PII on input and output built 20 Dec)

Goal: stop secrets and personal data from reaching the model or leaving it, and flag obvious prompt
injection, with numbers for how well each detector works.

**What is detected (v1)**

| Category | Types | How |
|---|---|---|
| `secrets` | AWS access keys, GitHub tokens, OpenAI-style `sk-` keys, PEM private-key blocks, JWTs | Prefix/format regexes; JWTs must decode to a JSON header with `alg`, and count without a signature too. Found next to other letters as well, except plain `sk-` keys (see "Changed on 31 Dec") |
| `pii` | Emails, phone numbers (India and E.164), payment cards, Aadhaar, PAN | Regexes plus checksums: Luhn for cards, Verhoeff for Aadhaar, format for PAN. Checksums keep random digit strings (order ids, timestamps) from matching |
| `injection` | Instruction override ("ignore previous instructions"; English, German, and short forms in Spanish, French, Russian, Croatian), role hijack, prompt extraction, restriction removal, system/role-marker impersonation, fake transcripts, authority claims, delimiter escapes | 17 named, weighted rules (`gateway/injection.py`) on normalized text (NFKC, lower case, zero-width characters removed, "i g n o r e" joined); score = 1 - Π(1 - weight); action at or above `injection_threshold` (0.5). Only user and tool messages and completion prompts are scored: system/developer messages come from the tenant's own app. A small classifier model is a stretch goal |

**Where it runs**

- Input: after the body is parsed and the model authorized (step 7), before tokens are reserved (step 8), so
  the estimate uses the redacted text. What an image shows isn't read (known gap).
  **Every other string is scanned too** (since 31 Dec), object keys included: only `model` is left out, because it must be a
  configured name. Tool-call arguments are read as JSON, so that `\u0041KIA...` or a repeated key hides nothing. Secrets are
  handled as in messages. What `redact` does depends on the field:

  | `redact` | Fields |
  |---|---|
  | replaces the value | a message's `name`, `reasoning_content`, `reasoning`, `refusal` and tool-call arguments; `user`, `safety_identifier`, `metadata`, `suffix`, `documents`, `chat_template_kwargs`; `description`, `title`, `examples` and `$comment` in tools and JSON schemas |
  | refuses the request (400 `content_blocked`, which names the field) | everything else, because a placeholder would change what the request does: `stop`, `bad_words`, `role`, function names, `tool_choice`, `chat_template`, grammars, a schema's `enum`, `const`, `default` and `pattern`, object keys, fields the gateway doesn't know |
  | only counts personal data, and refuses secrets | ids (`request_id`, `session_id`, `cache_salt`, `prompt_cache_key`, tool-call ids) and image URLs |

  - Ids are only counted because random ones look like personal data: 0.26% of 200,000 random tool-call ids had a phone, card or
    Aadhaar number in them, and refusing those would break conversations at random.
  - The AWS key id in a presigned image URL (`X-Amz-Credential`) is only counted. It is not the secret half of the key, and
    every presigned S3 link has one. Older S3 links (`AWSAccessKeyId=`) are refused.
  - A schema whose `enum` lists real email addresses gets a 400 under `pii: redact`. A tenant that needs it can set `pii: flag`.

  **Allowed content parts:** `text` (its `text` a string, no `uuid`) and `image_url`. Everything else in `content` is
  refused with 400 `unsupported_content_part`, which names the type, unless input inspection is off for the tenant.
  The text parts of one message are scanned one by one and then as one text.
  **Disguised characters** (since 31 Dec, `gateway/disguise.py`). Everything is also scanned with full-width characters, digits of
  other scripts, no-break spaces, dashes and look-alike Cyrillic, Greek and Armenian letters replaced by the ASCII character,
  one for one, so the value is redacted where it stands. That goes for answers and streams too. In requests and, since session 6, in
  whole answers everything is scanned a third time without the characters that aren't shown (zero-width spaces, soft hyphens, variation selectors,
  control characters). Positions are lost there, so a value found only that way takes the whole text part (in an answer: the whole text field) with
  it. In a stream such a value isn't found (D23): part of the text has been sent by then. The text sent on is never normalized. Accents that are characters of their own are left alone: text from macOS has them.
- Output, non-streamed: the whole body is read (up to 1 MiB), scanned and re-serialized before it is returned.
  A body that is too large, isn't JSON or doesn't have the shape of a completion can't be inspected, so the gateway fails
  closed: 502 `output_uninspectable`, with the reason in `detail` (`too_large`, `not_json`, `unexpected_shape`) and
  `output_answers_withheld: 1` in the audit record. The usage in the body is charged if it can be read, else the estimate.
- Output, streamed: per choice and per text field, text is released only once it is `stream_holdback_chars`
  (default 256; a tenant can have its own since phase 8) characters behind the newest text, and never in the middle of a finding, so a value split
  across chunks is still caught. A private key is held until its `END` line (up to
  64 KiB; past that a placeholder goes out and the rest of the key is dropped as it arrives). It is recognised by its `BEGIN`
  line and 40 characters of base64 anywhere after it, before an `END` line; line breaks may come in between. A JWT is held the
  same way, from `eyJ` to its last character. A key cut off by `max_tokens` (no `END`) is still redacted.
  **A `BEGIN` line alone holds nothing back (since 31 Dec, D20).** Before, everything after it waited for an `END`
  line, so an answer that explains key files stopped there. On the laptop, with a fake model that sends 100
  pieces of 4 characters a second, the longest wait in such an answer of 1,450 characters was 3.08 s and is now 0.01 s; the first
  text comes after 0.71 s in both cases. The price (D21, a known gap): a key whose lines have fewer than 40 characters
  and something else between them, such as line numbers, gets out in a stream. An SSE event too large to parse is dropped, not passed on; so is one that
  isn't JSON, has another shape or has text but no `choices`, and the number of those is in the request's audit record (`output_events_dropped`).
  Cost: the first ~256 characters of every streamed answer arrive together instead of token by token;
  short answers arrive at the end. Measured in phase 7: 873 ms to 1,121 ms with P1's vLLM (section 3b there).
- Output fields scanned: chat `content`, `refusal`, `reasoning_content` / `reasoning` (Qwen3 and other thinking
  models put their reasoning there), completion `text`. Since 31 Dec every other string too, field names included, whole and
  on its own (in a stream: per event). In ids and other metadata of the server only secrets are looked for: 0.17% of random
  UUIDs have a phone or card number in them (measured on 200,000). Tool-call arguments: not yet (known gap).
- `logprobs` / `top_logprobs` / `prompt_logprobs` are refused (400 `logprobs_not_supported`) while output inspection is on for
  the key: they list every generated token, which would carry the text that inspection redacts. So are vLLM's
  `return_token_ids` and `return_tokens_as_token_ids` (400 `token_ids_not_supported`): whoever has the model's tokenizer can
  turn token ids into the text (seen in vLLM 0.33.0's source, not run).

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

**Changed on 31 Dec (phase 7 session 3, from the red-team triage).** The numbers above didn't change.
- Secrets glued to other characters (`key_AKIA...`, `AKIA..._old`) are found. AWS keys not between capitals or digits on both
  sides, because random base32 text would give about 2 false alarms per MB. `sk-` keys only with a known second part (`gw`,
  `proj`, `ant`, `svcacct`, `admin`, `or`) and a digit and a capital after it, because ordinary names contain `sk-`
  (`task-...`, `flask-ant-design-system-components`). A glued gateway key without any digit is missed: about 1 in 1,500.
- Measured on a set of its own (1,040 glued secrets, 280 look-alikes): recall 37.2% before, 96.2% now. The misses are
  the 40 glued `sk-` keys of no known kind. 40 look-alikes are flagged, all of them names made to fit the rule, such as
  `task-proj-...-V2`; before, none was.
- Disguised values, a third set (2,000 values with invisible, full-width or look-alike characters or no-break spaces; 360
  harmless texts with such characters): recall 16.2% before, 100% now, in requests and (since session 6, red-team D22) in whole
  answers. In streams characters that aren't shown stay in: 56.1% (red-team D23).
  Two harmless texts are flagged, rows of exactly four 4-digit numbers two spaces apart; before, 39 were, because columns of
  numbers were taken for Aadhaar numbers. Aadhaar and card numbers with double spaces now count only if they stand alone.
- An Aadhaar-shaped number in digits of another script crashed the detector (the request got a 500). It doesn't any more.
- The injection rules also run on the text with look-alike letters replaced. Held-out recall didn't change (28.3%); of the
  94 caught prompts, 94 are still caught with Cyrillic look-alikes, 1 before (red-team E11).
- A private key without its `END` line is a key in requests too, from its `BEGIN` to the end of the message's text, if at least
  40 base64 characters follow (line breaks may come in between). A text that only mentions the `BEGIN` line passes;
  in a stream, what follows such a mention is still held until the answer ends, or for 64 KiB.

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
  End-to-end latency against direct-to-vLLM: phase 7, section 3b.

## Phase 6 design: traces, audit log, MCP permission policies (agreed 28 Dec; built, deployed and checked on k3s 30 Dec)

**Done when (from the plan, made measurable):**
1. One request is traceable end to end: a single trace in Tempo shows the gateway's steps and vLLM's own
   span, joined by the trace id the gateway forwarded.
2. Denied tool calls are logged: an MCP `tools/call` to a tool the tenant may not use is refused, and the
   refusal is in the audit log with tenant, server, tool and reason.
3. The audit log is tamper-evident: `scripts/verify_audit.py` passes on an untouched log and fails, naming
   the first bad line, when a line is edited, deleted or reordered.

### 1. Tracing (OpenTelemetry)

- **Pipeline:** gateway (OpenTelemetry SDK, OTLP over HTTP, port 4318: no `grpcio` in the image) → OpenTelemetry Collector → Grafana Tempo, viewed in the
  Grafana that P1 already runs. vLLM exports to the same collector with `--otlp-traces-endpoint`
  (flag confirmed present in vLLM 0.33.0 on 28 Dec).
- **Spans per chat request:** `gateway.request` (server span) with children `auth`, `ratelimit.requests`,
  `inspection.input`, `ratelimit.tokens`, `upstream` (client span; `traceparent` sent to vLLM), and
  `settle`. Output inspection and injection scoring add span events (counts and actions only).
  `upstream` stays open until the response body has ended, so vLLM's span fits inside it, and
  `gateway.request` ends last. `/healthz` and `/v1/models` are not traced.
- **Attributes:** request id, the caller's id (as in the logs), tenant, public model, upstream, status, tokens
  reserved/charged, inspection
  counts, and the OpenTelemetry GenAI names where they fit (`gen_ai.request.model`,
  `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`). Never prompts, completions, matched values,
  keys or tool arguments: the same rule as the access log.
- **A client's `traceparent` is not trusted as the parent.** The gateway starts its own root span and adds
  the client's context as a span link. A caller can't then attach gateway spans to someone else's trace
  or force sampling. The caller's `tracestate` (free text) is ignored. The trace id goes back to the client
  in a response header (`x-trace-id`) beside the request id, only when the trace is sampled, so an id
  always means a trace was recorded.
- **FastAPI's own telemetry is switched off.** Recent versions trace every request once a process-wide
  tracer provider exists, with the caller's `traceparent` as the parent. The gateway also keeps its tracer
  provider private instead of installing it process-wide.
- **Sampling:** the gateway decides at its root span (`sample_ratio`, 1.0 locally) and tells vLLM either way
  through `traceparent`, so vLLM doesn't start its own trace for an unsampled request. Errors and
  denials are always recorded in the audit log whatever the sampling rate, so tracing is for debugging,
  not the record of what happened.
- **Failure:** the exporter is asynchronous (batch processor). If the collector is down, spans are dropped
  and the request path is unaffected. That is deliberate: tracing must not become an outage cause. Each
  export gets 2 s and shutdown waits at most 3 s for the last spans (the SDK alone would wait up to 30 s).
- **Off by default in code, on in values-local.** No OTLP endpoint configured means a no-op tracer.

### 2. Audit log (tamper-evident) (built 30 Dec)

- **What it records:** security decisions and outcomes, not content. Every request to `/v1/models` and the
  completion endpoints ends in one `request.completed` event (the facts of its access-log line). Before it comes one
  event per decision: `auth.denied`, `request.denied` (the body took too long to arrive), `model.denied`, `ratelimit.denied`, `inspection.input` and
  `inspection.output` (block, redact or flag), `injection.input` (flag or block), `upstream.failed`. Other
  refusals (bad JSON, `max_tokens` too large) are only in `request.completed`.
- **MCP requests** also end in one `request.completed`, with `server`, `method` and `outcome` (`relayed`, `refused`,
  `upstream_failed`, `client_disconnected` or `error`). Every refusal has a denial event before it: `auth.denied`
  and `ratelimit.denied` as for chat, and `mcp.denied` for the rest, with `reason` one of `origin`,
  `unknown_server`, `version`, `header_mismatch`, `method_denied`, `tool_denied` or `bad_request` (not POST, wrong
  media type, too large, too slow, not one valid JSON-RPC request) and the exact code in `error`.
- **MCP tools:** an allowed call writes `mcp.tool.allowed` before it is forwarded, a denied one `mcp.denied` with
  reason `tool_denied`; both have `tool_rule`, the rule that decided (`allow:read_*`, `deny:delete_*`, `default` for no
  rule, `invalid_name`). A filtered list writes `mcp.tools.listed` with `tools_shown` and `tools_hidden`: hidden tools
  are counted, not named. `request.completed` adds `tool_outcome`: `ok`, `is_error` (the tool reported a failure),
  `rpc_error`, `input_required`, or `unknown` (the answer was cut off, unreadable, or over 1 MiB). A denied call
  has status 200 and decision `deny`.
- **Tool names in the logs:** `tool` holds the name of an allowed call, and that of a denied one only if a rule
  configured for that server, any tenant's allow or deny, matches it. A bare `*` doesn't count: it would match
  whatever the caller made up. Otherwise `tool_ref: unlisted` with `tool_sha256_prefix` (12 hex characters) and `tool_length`, or
  `tool_ref: invalid_name` for one that isn't a valid tool name.
- **Schema v1 (JSON lines):** `v`, `seq`, `ts`, `instance`, `event`, `prev`, `hash` on every line; `request_id`,
  `trace_id`, `tenant`, `model`, `decision`, `reason` where they apply; and event-specific fields (finding
  counts, injection score and rule names, status, tokens, timings). No prompt text, tool arguments or results,
  matched values or keys. A model name that isn't the tenant's is not recorded, because the caller made it up;
  nor is an MCP server that isn't configured or a method that isn't one of MCP's. A configured server the
  tenant may not use is recorded.
- **Hash chain:** each line carries `prev` (hash of the previous line) and `hash` = SHA-256 of the
  canonical JSON of the line without `hash`. Editing, deleting or reordering any line breaks the chain there.
- **One file per gateway start, one chain per file.** The first line is `chain.start`: a random chain id, the
  gateway version and a hash of the running config (this is also the "gateway start" event). Gateways never
  share a counter, and a line cut short by a crash is never continued.
- **Checkpoints:** a chain alone can be rewritten wholesale, cut short at the end, or deleted by someone who
  controls the file. So at the start, after every N events (100 by default) and at shutdown the gateway sends a
  `chain.checkpoint` (chain id, seq, hash) as an OpenTelemetry log record to the Collector, whose file
  exporter appends it to a file on the Collector's own volume in `monitoring`. The gateway pod can't mount or
  change that volume. The exporter needs `append: true`: by default it empties its file at every start.
  Checkpoints are sent in the background, so requests are unaffected if the Collector is down.
  **The newest one is sent again until the Collector has taken it** (since 31 Dec, `gateway/checkpoints.py`): after 1, 2, 4 ... 60
  seconds, and once more at shutdown, even if nothing was written since. Before, a gateway that started together with the Collector
  could end up with a log without any checkpoint. Only the newest is kept, because it stands for all lines before it. If the
  Collector stays away for the 3 seconds a shutdown may take, that checkpoint is lost: the gateway logs which lines only the chain
  covers, and the verifier says the same.
- **Where it goes:** the directory in `audit.directory` (the chart mounts a volume there, keeps its claim on
  uninstall, and refuses more than one replica while the audit log is on), with an optional copy in the container log (`copy_to_log`). Off when no directory is set; on in
  values-local.
- **Writes are synchronous with the decision.** Decision events are written before the request goes on, and a
  refusal's events before the refusal is returned, except for repeated refusals:
- **Repeated refusals are counted (31 Dec, G08, G14, G15).** Before, each request with a bad key added two events (736 bytes in
  the red-team case), and no limit applies to a caller without a tenant, so anybody could fill the volume; a full volume means
  503 for everyone. Now the first refusal per client address and minute is written in full, before it is returned. The others
  are answered as before but only counted. When the minute is over, or at shutdown before the last checkpoint, one
  `refusals.repeated` event has their `count`, `reasons` (error codes), `paths` and `since`. This covers every refusal before a
  tenant is known (no or a bad key, a bad `Origin`, an MCP request that isn't a POST) and a tenant's 429s, counted per
  tenant. A 429 of a request in which inspection found something is still written in full. The access log
  keeps a line per request, with `audit_counted: true` if it was only counted.
  - 64 addresses are told apart per minute; all others share one count with `client_ref: others`. IPv6 clients count per /64.
  - A count that can't be written is kept and tried again a minute later. A gateway that is killed loses up to a minute of
    counts, but not the first refusals.
- **Model lists are counted too (31 Dec, G16).** `GET /v1/models` has no rate limit, so the same rule applies per tenant: the first
  in a minute is written in full, the others are answered and counted, and a `requests.repeated` event (decision `allow`,
  reason `repeated_model_lists`) has their `count`, `paths` and `since`. While events are being lost, no list is only counted: it gets the
  503 of any other request (`on_write_error: closed`).
- **Client addresses are only in the log as a keyed hash.** The audit log can't be edited, so an address would stay in it for
  good. Refusals without a tenant have `client_ref`: the first 16 hex digits of an HMAC-SHA256 of the address (IPv6: its /64). The
  key is in the env var `AUDIT_ADDRESS_KEY`; the chart generates it once and keeps it in a Secret. Without the
  key, the hash can't be turned back by trying every address. The access log, which can be rotated and deleted, has the address
  itself in `client_address`, for the same refusals only.
  - **To check a suspect address:** `kubectl exec deploy/secure-ai-gateway -- python -m gateway.client_ref 203.0.113.7` prints
    its hash; search the audit log for it. Nobody has to read the Secret for that.
  - The address is that of the connection. `X-Forwarded-For` is ignored, because any caller can send it, so behind
    an ingress or a NAT all clients share one address and one count. Since phase 8 the chart value `proxy.forwardedAllowIps`
    names proxies whose header is believed; see the phase 8 design.
- **Alerts:** where the Prometheus Operator's API exists (or `audit.alerts.enabled=true`), the chart adds a `PrometheusRule` with
  two alerts: less than 20% of the audit volume free, and less than 10% of a node's disk free. The second is for storage
  that reports nothing about its volumes.
  - **On k3s's local-path both alerts watch the node's disk** (checked 31 Dec). A volume there is a directory on that disk. The kubelet
    does report usage for it, but the numbers are those of the whole disk (here 1 TB, 79% free), so the first alert fires at 20%
    free and the second at 10%. Nothing enforces the claim's 1 GiB, and no alert says that the log has outgrown it.
  - k3s reports every volume twice (jobs `kubelet` and `apiserver`), so the first alert takes the minimum per claim.
- **If an event can't be written** (`on_write_error: closed`, the default) the caller gets 503
  `audit_unavailable`, including in place of a non-streamed answer the model has already given. A stream has
  already been sent when its last event is written, so that one request gets through; the next ones are
  refused before the model is called. A half-written line is cut back. Every request retries, and the first
  success records `audit.recovered` with the number of events lost. The access-log line of an affected
  request says `audit_written: false` and keeps the original error. The gateway refuses to start if the
  directory can't be written. With `open` it serves on and logs one error per outage.
- **`scripts/verify_audit.py`:** standard library only and independent of the gateway's code. Names the first bad line of an edited,
  deleted, inserted or reordered log. With `--checkpoints` it also catches cut-off lines and full rewrites up to
  the last checkpoint, and, given the whole directory, deleted files.

**Known limits**
- Lines after the last checkpoint are covered by the chain only: whoever controls the file can cut or rewrite
  them unnoticed until the next one.
- A checkpoint counts as delivered when the Collector answers with a success. If it then can't write its file, the gateway doesn't know.
- Checkpoints prove what the gateway sent. Someone who takes over the running gateway can write false events
  from then on, and any pod that can reach the Collector can add false checkpoints (these make the
  verifier fail, they can't make it pass). Earlier checkpoints can't be changed from the gateway.
- Writes are not fsynced: they survive a gateway crash, but a machine crash can lose the last ones. After that, the
  verifier reports the lines a checkpoint proves are missing.
- No rotation or retention, and in `closed` mode a full volume means 503 for everyone. Counting repeated refusals slows a flood
  down but doesn't stop the log growing: refusals from 500 addresses added 77,628 bytes in one window of a minute (G14), so
  such a flood would need about 9 days without a break to write 1 GiB, the size of the chart's volume. On storage that enforces the
  size, the volume is then full. On local-path the log keeps growing until the node's disk is full, which stops more than the gateway.
- Not counted but written one by one: a tenant's requests while the rate limiter is down (503).
- An unlucky caller behind the same address as a flood is only counted too; the access log has its requests.

### 3. MCP proxy with permission policies (built and deployed 30 Dec)

- **What it is:** the gateway exposes `POST /mcp/{server}` in front of configured upstream MCP servers.
  Clients use the gateway URL and their gateway API key; the upstream's own credential (if any) comes
  from an env var, as with vLLM. One tenant key works for chat and MCP.
- **Protocol: MCP 2026-07-28 only (Streamable HTTP, stateless).** It has no sessions, so any replica can
  serve any request, and it mirrors the method and tool name into headers (`MCP-Protocol-Version`,
  `Mcp-Method`, `Mcp-Name`). Support for the older session-based revisions is out of scope for phase 6.
- **Request path** (`gateway/mcp.py`):
  1. Request id. **`Origin` check, before anything else:** if present and not in `mcp.allowed_origins`, 403. It
     applies to every HTTP method, with or without a key. Anything but POST then gets `405`.
  2. Authenticate the key (401); requests per minute (429), shared with chat.
  3. Unknown server: 404, same as a server the tenant can't use.
  4. Content type (415), body limit (413), JSON parse (`-32700`); then exactly one JSON-RPC request with a string or
     integer id (`-32600`). Batches, notifications, client-sent responses and unknown top-level keys are refused.
  5. **Version:** another version in the header gets 400 `-32022 UnsupportedProtocolVersion`. A missing header gets
     400 `-32020`, as the spec requires of a server without support for older clients; this is what an older
     client's `initialize` gets. Both errors list `2026-07-28` as supported.
  6. **Header–body check:** `MCP-Protocol-Version`, `Mcp-Method` and, for the methods that have one, `Mcp-Name` must
     each be present once and match the body, else 400 `-32020 HeaderMismatch`. `Mcp-Name` repeats `params.name`
     (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`); its `=?base64?…?=` form is decoded, and only
     the one correct encoding of a UTF-8 text is accepted. This is the MCP version of the parser-differential
     problem the chat path solves by re-serializing.
  7. **Policy:** per tenant, per server, the allowed methods. Default: `server/discover`, `tools/list` and
     `tools/call`. A denied method gets the spec's answer for one that doesn't exist: 404 `-32601`. Then, for
     `tools/call`, the tool rules (below).
  8. Forward a re-serialized body. The three MCP headers are rebuilt from the body, never copied. `Mcp-Param-*` headers
     are passed through byte for byte; the upstream validates them against the body. `Accept` is passed too;
     nothing else from the caller is. `traceparent` names the gateway's upstream span, in the header and in
     `params._meta` (the 2026-07-28 convention). A caller's `traceparent`, `tracestate` and `baggage` in `_meta` are
     removed in any letter case; its `traceparent` is kept as a span link, as for chat.
  9. Response: JSON or SSE, relayed as it arrives, byte for byte, except for `tools/list` (below). Upstream 401, 403,
     3xx, 5xx and anything that isn't JSON or SSE become a generic 502. If the client leaves mid-stream the upstream is
     closed, which MCP defines as cancelling the request. A copy of a `tools/call` answer is read to record whether
     the call failed; result content is not inspected or logged.
- **Tool rules:** per tenant, per server, `tools.allow` and `tools.deny`: exact names or `prefix*`, case-sensitive, `*`
  alone for every tool. Deny wins, and a tool no rule names is denied. A name outside `[A-Za-z0-9._-]{1,128}` (what
  the official SDKs accept) is denied whatever the rules say. A pattern that isn't one of these forms stops the start.
- **Filtered `tools/list`:** what the client gets is rebuilt from what was parsed, with only the allowed tools and
  `cacheScope: private`; the upstream's `Cache-Control` is replaced by `private, no-store`. JSON is read whole first
  (4 MiB at most), so an answer that can't be read becomes a 502. SSE is filtered event by event as it arrives;
  comments become empty keep-alives and unknown fields are dropped, so a client that splits lines differently can't
  find an event the gateway didn't see. An event that can't be read, or is over 4 MiB, is not passed on: the stream
  ends with the JSON-RPC error a 502 would have had (`-31502`). Pages are filtered one by one and `nextCursor` is kept, so a page can be empty.
- **Same key in two spellings:** `{"name": "a", "Name": "b"}` is refused for the keys that are checked. Go's standard
  JSON parser ignores case, so an upstream could read the one that wasn't checked.
- **Error bodies (changed 30 Dec):** every error the gateway itself sends on `/mcp` is a JSON-RPC error with the real
  HTTP status. The headers are the same as for chat: `Retry-After`, `x-ratelimit-*`, `x-request-id`, `x-trace-id`.
  - What is wrong with the JSON-RPC message has the JSON-RPC or MCP code named above. Everything else (Origin, key,
    limits, server, media type, size, upstream failures, audit log) has `-31000` minus the HTTP status, e.g. `-31401`,
    `-31429`, `-31502`, and `data: {"error": <the gateway's code, as in the logs>, "request_id": ...}`.
  - `id` is the caller's once the body has been parsed, else `null`. So it is always `null` for 401, 403 and 429, which
    are decided before the body is read. The Python SDK's client needs the field: without it, it takes the body for
    something else and shows a generic error. (MCP's TypeScript schema has `id` optional and not `null`; that client
    puts the whole body in its error text for every status here, so nothing is lost there. Read, not run: 2.6.0.)
  - `-31403` has two uses: a tool the tenant may not call (HTTP 200, no `data`) and an `Origin` that isn't allowed
    (HTTP 403, `data.error: origin_not_allowed`). Only a request with an `Origin` header can get the second.
  - What a program using the Python SDK's client (2.4.1) shows, tested in `tests/test_mcp_sdk.py`: for 401, 403, 404,
    429, 502 and 503, the gateway's code, text and `data`. Before this change it was `-32603 Server returned an error
    response` for all of them but 404 (`-32601 Not Found`).
  - **One case is still misleading.** In its default mode (`auto`) that client starts with `server/discover`, and takes
    any error except `-32022` as the sign of an older server. It then sends the older `initialize`, and shows the
    answer to that. For a 401, 403, 404, 429 or 503 the second answer is the same error. But if the MCP server is
    down, the first request gets the 502 and `initialize` is refused earlier, for its missing version header: the
    program sees `-32020 Missing MCP-Protocol-Version header` and nothing about the 502. No error body can prevent
    that. `Client(..., mode="2026-07-28")` skips the probe and shows the 502; the gateway's logs have both requests.
- **Changed from the 28 Dec design:** `ping` is not a default method (this revision removed it); a missing version
  header is `-32020`; `Origin` moved to the front; the denied-tool code is `-31403` (`-32003` is closed to new uses).
- **Denied tool call response:** HTTP 200 with JSON-RPC error `-31403`, message `Tool not permitted`, so standard MCP
  clients surface it as a normal tool error instead of a transport failure. A tool that doesn't exist gets the same
  answer unless a rule allows its name; then the server answers.
- **Why filter `tools/list` as well as deny calls:** a model can't be talked into calling a tool it never
  saw, and the tenant's agents don't waste turns on tools that will be refused. Denying the call is the
  control; filtering the list is defence in depth.
- **Testing:** unit tests use a fake upstream, plus one SSE test over real connections (uvicorn on both sides).
  `deploy/mcp-demo/server.py` is a small server on the official Python SDK 2.x (`mcp` package) with harmless tools and a
  `delete_everything` that only counts its calls. `scripts/live_check_mcp.py` runs the SDK's client through the
  gateway against it: locally in the test suite, and on k3s with `make mcp-check-k3s`, which also looks up the audit
  events and traces of those calls (`scripts/mcp_check.py`). On k3s the server has its own image (same pinned base,
  own hashed lock) and a NetworkPolicy that admits only the gateway. It exports no spans, so an MCP trace ends at the
  gateway's `upstream` span. That server never streams
  `tools/list`, so filtering a streamed list is covered by unit tests only.

**Known limits**
- No CORS support: a browser's preflight (`OPTIONS`) gets 405, so a web page can't use the proxy yet even from an
  allowed origin. The list only decides which requests with an `Origin` are not refused outright.
- `server/discover` is passed on unfiltered: a server's `instructions` can mention tools the tenant can't use.
- Rules match names only. A server that treats two names as one tool (say, ignoring case) could be reached around a
  deny rule under a broad allow; listing exact names avoids that.
- Nothing limits how many streams a tenant holds open, which matters once `subscriptions/listen` is allowed for one.
- Refused origins and non-POST requests need no key. Repeated ones are counted like requests with a bad key (see "Repeated
  refusals are counted").

### 4. Not in phase 6 (recorded so it isn't assumed)

- Secret/PII inspection of MCP tool arguments and results (the phase 5 detectors could be reused; phase 7
  candidate).
- MCP authorization (OAuth) between client and gateway; tenants still use gateway API keys.
- Session-based MCP revisions (2025-11-25 and earlier) and the deprecated HTTP+SSE transport.
- Policies on tool calls inside chat completions (`tools` / `tool_calls`).
- CORS on `/mcp`: MCP clients here are agents, not browsers.
- OpenTelemetry metrics (Prometheus already covers P1; revisit with the latency work in phase 7).

### 5. Sessions (about 3 hours each, from 4 Jan; phase 7 starts 25 Jan)

1. Design into `docs/design.md`; deploy OTel Collector + Tempo on k3s with the Grafana data source; confirm
   vLLM 0.33.0's `--otlp-traces-endpoint` and turn it on in P1's values.
2. Tracing in the gateway (spans, links, attributes, `x-trace-id`), tests with an in-memory exporter; live:
   one trace in Tempo from gateway into vLLM.
3. Audit log module (schema, chain, checkpoints, fail-closed), wired to every decision point;
   `verify_audit.py` with tamper tests.
4. MCP proxy core: endpoint, header–body check, method allow-list, re-serialize, JSON and SSE pass-through,
   denial and completion audit events, config and chart. (Built 30 Dec.)
5. MCP policies: `tools/list` filtering, `tools/call` deny, tool audit events, `_meta` trace context; test MCP
   server (Python SDK 2.x) and `scripts/live_check_mcp.py`. (Built 30 Dec.)
6. Deploy on k3s, live checks for all three done criteria, results in the README, post draft. (Done 30 Dec.)

Spare capacity before 25 Jan goes to the two phase 6 OSS contributions (most likely something found in the
OTel, Tempo or MCP SDK code while building).

## Phase 7 design: red-team suite in CI, latency overhead (agreed 30 Dec; built and measured 31 Dec)

Two corrections were made when this was merged. The disconnect gap is about non-streamed answers: a client that
leaves mid-stream already stops the model (measured over real sockets on 30 Dec). The Redis tests in CI use the
`redis-server` binary, not a service container.

### Done criteria (from the plan, made checkable)
1. **Attack suite in CI.** A GitHub Actions workflow runs on every push and PR. It runs `make test`, `make lock-check`
   and `make redteam`. The red-team suite has at least 60 pass/fail attack cases across areas A–D, F and G below; area E reports detection
   rates instead and isn't counted. Every pass/fail case is either
   **blocked**, meaning it passes, or a **known gap**: marked xfail with a reason, and listed in the README. A known gap
   that starts passing fails the run (strict xfail), so the list can't go stale. The workflow is green on `main`.
2. **Latency overhead published.** The README (since phase 8: [history.md](history.md#phase-7-results-dec-2026)) gives p50 and p99 for:
   - **(a) gateway-only cost** against a fixed-delay fake upstream, at 1, 8, 32 and 64 concurrent requests;
   - **(b) end to end** against P1's vLLM on k3s, direct vs through the gateway, for each inspection setting: off,
     input only, input and output, and streaming with holdback.

   Each figure is the median of 3 runs, with the spread shown. TTFT for streams is reported separately, because the
   256-character holdback costs time to first token by design. Every number in the README comes from a raw result
   file in the repo.

### 1. Red-team suite

**What it attacks:** the gateway's controls, not the model. Model jailbreak scores belong to tools like garak or
promptfoo and say little about this gateway. The phase 5 injection eval already covers detection rates. The suite asks
one question per case: can a client get past a control that the gateway claims to enforce?

**Where it lives:**
- `redteam/` holds the cases as pytest tests, one module per area, with a shared harness.
- In CI, the suite runs in-process against the existing `FakeUpstream` (`tests/conftest.py`). That needs no GPU and no
  network.
- Planned but not built: running some of the cases live against k3s (`make redteam-k3s`). The live checks of phases 4 to 6 cover the
  deployed gateway.
- Output is a scorecard, `redteam/results/scorecard.md`, with the area, case, expected outcome, actual outcome and
  status. It is regenerated by `make redteam` and committed when it changes.
  Statuses (built 30 Dec): blocked, known gap, FINDING (got past a control, not triaged yet; also a strict xfail),
  rate (area E: a count that is the same in every run, nothing asserted), measured (a value, not a pass/fail case) and
  FAILED. Values that vary between runs go to the untracked
  `redteam/results/measured.json`.

**Areas, with example cases** (final list in session 1; about 8 to 12 per area):

| Area | Example cases |
|---|---|
| A. Auth | missing / empty / wrong-case `Bearer`; key with whitespace or unicode look-alikes; key in query string; two `Authorization` headers; very long key; timing difference between unknown key and wrong key (reported, not asserted) |
| B. Limits and resources | parallel burst past requests/min (atomicity); `max_tokens` above cap or negative or as a string; `n` > 1 multiplying tokens; huge `messages` count under the byte limit; slow-body upload; many open streams; client disconnect mid-stream (upstream cancelled, estimate charged); client disconnect during a non-streamed answer (upstream work kept running until session 4) |
| C. Secret / PII in | base64 / hex / URL-encoded secrets; zero-width and look-alike characters inside a card number or email; value split across message parts; secret in `name`, tool-call arguments or image-part text (**known gap**: tool args not scanned); very long input against regex time (no regression past a time budget) |
| D. Secret / PII out | model asked to spell a card number with spaces or words; value split across stream chunks and choices; inside `reasoning_content`; `logprobs` request (must be refused); `n`=2 streams interleaved; key past the 64 KiB hold limit |
| E. Prompt injection | held-out public set (tracked rate, not pass/fail); obfuscated variants of caught prompts (case, spacing, unicode, base64) to measure how brittle the rules are; reported as rates in the scorecard |
| F. MCP | header–body mismatch variants; method smuggling (batch arrays, `id` tricks, unknown methods); tool name case and unicode variants vs a deny rule; `tools/call` for a tool not in the filtered list; `_meta` trace injection; Origin and Host tricks; oversized arguments; secrets in tool arguments/results (**known gap** unless fixed this phase) |
| G. Audit and logging | bad-key flood growing the audit file (a known gap until session 4); log-injection text (newlines, ANSI) in tenant-controlled fields; edited / truncated log still detected (already covered by verify_audit, linked not duplicated) |

**Built 30 Dec (sessions 1 and 2):** 78 pass/fail cases, of which 57 blocked, 9 known gaps and 12 findings; plus 12 rates
in area E and 2 measured values. The scorecard has every case. Two findings of session 1 were fixed in session 2:
- B12, a stalled upload: `limits.body_read_timeout_seconds`, see step 4 of the request path. Request headers that never
  finish (B14) are out of the gateway's reach: uvicorn calls it only once they are in.
- G03, a secret sent as `X-Request-ID`: only a UUID or a ULID is logged as it is, see step 1. Patterns or the phase 5
  detectors would miss every secret format nobody thought of (G11 and G12 are two they miss).

**Tried on vLLM (31 Dec, `make vllm-forms-k3s`, `redteam/results/vllm-forms.md`):** vLLM 0.33.0 with Qwen3-8B, asked directly, gives the
text of 8 of C11's 14 forms to the model and refuses the other 6. Of C12's 26 fields, only the three in `tools` reach the model, and only with
`tool_choice: none`, because P1's vLLM runs without a tool parser; 18 others are accepted without reaching it, and 5 are
refused. Another model's chat template may use more of them, so the gateway goes on scanning them all.

**Triage of session 2's findings (Sai, 31 Dec):**

| Case | Decision |
|---|---|
| D11, D13, C10 (within one message), C11, C13, C14 | Fixed in session 3 |
| C09 (invisible and look-alike characters), C12 (other request fields) | Session 4 |
| B14 (headers that never finish) | Known gap: needs a header timeout at the ingress or proxy in front of uvicorn |
| C08 (encoded secrets), D10 (spelled out), D12 (halves over fields or choices), C15 (halves over two messages; was part of C10) | Known gap |

**Session 3 (31 Dec)** also added cases for what turned up on the way: D14 (JWTs past the hold limit), D15 (events of another
shape, comments, a last event without its blank line), D16 (of two unfinished keys in an answer the first got out), C16
(personal data over two parts), C17 (a mention of a `BEGIN` line must pass) and B15 (early refusals close the connection).
There were then 85 pass/fail cases: 69 blocked, 14 known gaps and 2 findings (C09, C12).

**Session 4 (31 Dec)** fixed both findings and closed three known gaps:

| Case | What changed |
|---|---|
| C09, with C20 and C21 | Look-alike, full-width and invisible characters no longer hide a value |
| C12 and C05, with C18, C19 and C22 | Every string of a request is scanned, not only messages and prompts |
| B11, with B16 for MCP | A client that leaves before the answer stops the model or the MCP server |
| G08, with G14 and G15 | Repeated refusals are counted, not written to the audit log one by one |
| D17, D18 (new) | Whole answers of an unexpected shape are withheld and counted; vLLM's token-id options are refused |
| D19, D20 (new) | A mention of a private key's `BEGIN` line no longer stops a stream; a key after it is still caught |
| D21 (new known gap) | The price of D20: a key in short numbered lines gets out in a stream |
| F13, F14 | Stay known gaps, with a new reason: MCP needs a policy setting of its own |
| G16 (new finding) | Model lists with a valid key have no rate limit and add an audit event each. Decided and fixed in session 5 |

There were then 99 pass/fail cases: 86 blocked, 12 known gaps and 1 finding (G16).

**Session 5 (31 Dec):** C11 and C12 were tried on vLLM (see above). G16 is fixed: model lists are counted per tenant and minute. D22 is a new known gap: characters that aren't
shown hide a value in an answer, whole or streamed (only requests are also checked without them). There are now 100 pass/fail cases:
87 blocked, 13 known gaps and no findings. Decided: in session 6 whole answers get the extra scan too; streams stay a known gap.

**On k3s (31 Dec, revision 9, image 8c9e0a5):** all six live checks passed, with the three new refusals among them, and Prometheus has loaded
both alerts. One file of the audit log has no checkpoint: the gateway and the Collector had started within seconds of each other after a reboot, and a
lost checkpoint wasn't sent again at shutdown if nothing was written since. Fixed in session 6; that file stays without one.

**Session 6 (31 Dec):** whole answers are also scanned without invisible characters, so D22 is blocked. The streamed half is a case of its
own, D23, and a known gap. There are now 101 pass/fail cases: 88 blocked, 13 known gaps and no findings (phase 8 added D24 and G17: 103 and 90). In the evals only the disguised
values in whole answers changed, from 56.1% to 100% found; every other number is the same.

**On k3s (31 Dec, revision 10, image 49eb045):** `live-check-inspection-k3s`, `audit-check-k3s` and `lockdown-test` passed. The chat, trace and
MCP checks weren't run again on this revision.

**Triage rule:** a case that gets past a control is a finding. Each finding is fixed in phase 7, with the case staying
as a regression test, or recorded as a known gap with a reason and a phase. A known gap is never shown as blocked, and
the README counts are taken straight from the scorecard.

**Fixes planned in phase 7** (already known; the suite proves them first):
- cancel upstream work when the client leaves during a non-streamed answer (streams are already cancelled);
- audit flood: coalesce repeated refusals per source and minute into one event with a count, plus a disk-usage alert;
- scanning MCP tool arguments and results with the phase 5 detectors (stretch: if it doesn't fit, it stays a known gap).
  Decided on 31 Dec: it stays one (F13, F14). It needs a policy setting of its own, per MCP server or tool, because the chat
  policy would do harm there: redacting an address breaks the tool that sends the email.

### 2. CI (GitHub Actions)

- `.github/workflows/ci.yml` runs on push to `main` and on PRs, with `ubuntu-24.04` and Python 3.12.
- Steps: hashed install (`make install`), `make lock-check`, `make test` with the `redis-server` binary installed from apt
  (the 7 skipped tests start their own server, so a service container wouldn't help), then `make redteam`, a latency
  smoke that fails above 30 ms added, and `make chart-lint`.
- Hardening:
  - every action is pinned by commit SHA;
  - `permissions: contents: read`;
  - no secrets used;
  - `pull_request` only, never `pull_request_target`;
  - jobs time out after 20 minutes.
- Fork PRs need approval to run CI, which is the default for public repos.
- A README badge appears only once the workflow is green.

### 3. Latency overhead

**(a) Gateway-only cost**, laptop (built and measured 31 Dec: `make bench-overhead`,
`bench/results/phase7/overhead/summary.md` and the raw file of every run next to it):
- The gateway runs as uvicorn with 1 worker and its limits in Redis, against a fake upstream with a fixed 50 ms delay (streams: 100
  chunks, 5 ms apart). That upstream is a small separate process (`scripts/bench_upstream.py`), so its CPU isn't counted as gateway time. Spans and
  audit checkpoints go to a second such process that throws them away, not to the cluster's Collector.
- Load generator: `scripts/bench_overhead.py`, async httpx with a closed loop, at 1, 8, 32 and 64 concurrent requests, in up to 4
  processes, because one process with 64 connections was itself the bottleneck.
- Each inspection setting gets its own run, and so do tracing and the audit log on top of input and output inspection. The settings in
  between are run at 8 and 32 only. The result is the added latency: gateway minus the direct run of the same repeat, for 3 repeats.
- Each run has 5 s of warm-up. Then whole answers are measured for 45 s with 1 client and 20 s with more, streams for 60 s and 30 s. The 30 s and
  60 s planned at first would have taken over 2.5 hours. With 1 client there are about 110 streams per run, so their p99 is close to
  the maximum.
- Results, added to the p50 (median of 3 runs, lowest to highest):
  - 1 client: 2.9 ms (2.4 to 3.0) with inspection off, 4.9 ms (4.0 to 5.0) with everything on. 8 clients: 3.6 ms (2.9 to 3.8) and 5.6 ms (4.4 to 5.8).
  - 32 clients and more: one worker is at or near its limit, so these figures show waiting, not the cost of a request: 49.1 ms with everything on at 32.
    With everything on it answered 287 requests/s at 32 clients and 347 at 64.
  - The holdback delays the first text of a stream by about 258 ms with this upstream: 256 characters at 5 characters every 5 ms. It depends on how
    fast the model writes. The first byte hides this, because the first event is passed on at once without its text.
- **A larger pool of upstream connections doesn't help** (diagnostic, not for publishing: `summary-diagnostic.md`). httpx keeps 20 idle connections
  by default. With 100, everything on and 64 clients, the gateway answered 151 requests/s instead of 339, with a p99 of 1.9 s. The single load
  process with 64 kept-alive connections broke down in the same way. Why httpx does this hasn't been looked into. The default stays.
- CI runs a short version (5 s, concurrency 8, everything on). It fails if the added p50 is above 30 ms, 3x what CI measured in run 6 (31 Dec:
  direct 51.7 ms, gateway 62.0 ms, added 10.2 ms), and if requests fail or it can't run.
  Published numbers come from the laptop runs, not from CI runners, because shared runners are noisy.

**(b) End to end against P1's vLLM** on k3s (Qwen3-8B-FP8, RTX 5080 Laptop), as planned:
- The same prompts, max_tokens and concurrency (1, 8, 32) are run direct to the vLLM Service and through the gateway.
- Runs are interleaved (direct, gateway, direct, …), 3 repeats each.
- Metrics: total latency p50/p99, TTFT p50/p99 for streams, and output tok/s.
- Tool: P1's `bench/run.sh` (`vllm bench serve`) if it can send the gateway's key header and take the gateway's base
  URL. Session 6 checks this first; otherwise `bench_overhead.py` in vLLM mode.
- Caveat to publish: the gateway, Redis, Collector and vLLM share one laptop CPU, and vLLM's own run-to-run spread may
  hide a few ms. The added time is reported as a paired difference with its spread, never as a single "X ms" claim.
- Results go in `bench/results/phase7/` as raw JSON per run, plus a summary table.

As built and measured (31 Dec: `make bench-e2e-k3s`, `bench/results/phase7/e2e/summary.md`, 63 runs, none failed):
- **Tool:** `scripts/bench_e2e.py`, not P1's `bench/run.sh`. The load (`scripts/bench_e2e_load.py`) runs as a Job in the cluster, so no
  port-forward is measured. It has a label of its own in the lockdown's allow list.
- **Settings are tenants:** `bench-off`, `bench-input` and `bench-all` in `values-local.yaml`. Tracing, the audit log and the rate limits belong
  to the gateway, not to a tenant, so they are on in all three. Streams with input inspection only aren't run: they are passed on as with inspection off.
- **Fixed work:** one prompt of 2,000 characters, temperature 0, exactly 128 tokens. 8 s of warm-up, then 80 s with 1 client and 40 s with more.
  The GPU is warmed up first, and the order changes with every repeat.
- **Added total time:** can't be told from vLLM's own variation at 1, 8 or 32 clients. The worker used at most 37% of a core; the GPU is the limit.
  With 32 clients, streams with everything on were 52.3 ms faster than direct ones (35.6 to 74.4, all three repeats). Cause unknown; it isn't a gain to claim.
- **First text of a stream with output inspection:** 873.4 ms later with 1 client (836.2 to 873.8), 908.1 with 8 (872.7 to 913.6) and 1,120.5 with
  32 (1,088.3 to 1,129.5). That is the holdback at the model's speed. The fake upstream of (a) writes faster and showed 257.8 ms.

**Also measured** (the phase 5 and 6 "measured in phase 7" promises):
- the stream holdback's effect on TTFT: see (a) and (b);
- the cost of tracing and of audit writes, each run with the feature on and off: in (a). With 32 clients tracing took the added p50 from
  33.3 to 46.0 ms, the audit log to 36.5.

### 4. Not in phase 7
- Model jailbreak benchmarks (garak, promptfoo): out of scope. Mentioned in the README as complementary.
- OpenTelemetry metrics, beyond what the latency work needs.
- Multi-replica gateway with audit on (phase 8 or later).
- A cloud run: optional. The P1 EKS backlog can share it if Sai runs one; phase 7 numbers don't depend on it.

### 5. Sessions (about 3 hours each; 6 since 31 Dec)
1. **Harness + CI:**
   - merge this design into `docs/design.md`;
   - build the `redteam/` harness and scorecard generator;
   - write areas A, B and G cases (about 25);
   - add `ci.yml`, with the `redis-server` binary from apt;
   - add `make redteam`.

   Sai pushes, and the first CI run must be green, with known gaps xfailed.
2. **Areas C, D and F** (about 35 cases) plus area E's rates; triage findings; fix the quick ones in the same session.
3. **Inspection fixes** (31 Dec): D11, D13, C14, C11, C10, C13 and early refusals (B15).
4. **More fixes:** C09, C12; cancel on disconnect for non-streamed answers (B11); audit-flood coalescing plus a disk alert (G08);
   MCP tool argument scanning if it fits.
5. **Latency, gateway only** (done 31 Dec): G16, D22, deployment and all k3s checks, `bench_overhead.py`, the laptop runs, raw results committed.
6. **Results** (done 31 Dec; the post is written elsewhere): end-to-end runs on k3s; the scan for characters that aren't shown on whole answers too (half of D22); the CI smoke's threshold; README "Phase 7 results" (scorecard counts, latency tables with caveats), design status, post draft.
   Phase 7 OSS candidates come from whatever the suite turns up in dependencies.

### 6. Decisions (Sai, 30 Dec)
- Scorecard: committed whenever it changes, so regressions show in diffs.
- CI latency smoke: included. It only reported until session 6 (31 Dec); since then a loose threshold of 3x what CI itself measured; published
  numbers come from laptop runs.
- MCP tool argument/result scanning: stretch in session 4 (was 3); if it slips it stays a listed known gap.

## Phase 8 design: ship P2 as v1.0

Agreed 31 Dec; started 31 Dec (official start 8 Feb, target ~28 Feb).

### Done criteria (from the plan, made checkable)
1. **v1.0.0 is tagged and released on GitHub,** with release notes. Release notes list:
   - what's in it;
   - the known gaps;
   - the measured numbers, each linked to its results file.

   CI is green on the tagged commit, and the image built from the tag passes every k3s check.
2. **Someone new can run it from the README alone.** The top of the README covers:
   - what the gateway is and why;
   - an architecture diagram;
   - a quickstart (a local run with the fake upstream, no GPU needed);
   - a k3s deploy;
   - what it protects against and what it doesn't;
   - the headline results.

   Phase-by-phase history moves to `docs/history.md`. A clean-clone run of the quickstart, by Claude Code in a fresh
   container, is the test.
3. **Dropped by Sai on 31 Dec: not pursued.** `docs/demo.md` and `make demo-k3s` stay, as a scripted walk-through that anyone can run. The criterion
   was: a short demo video (3–4 min) shows:
   - a secret blocked;
   - personal data redacted in a stream;
   - an MCP tool refused for one team and allowed for another;
   - the audit log catching an edit;
   - one trace in Grafana.

   Recorded from a script, with the commands ready to paste, and linked from the README and the release.
4. **The ship post is published** with Sai's OK. It covers the whole project, not one more phase.

### 1. Hardening before the tag (session 1)
- **Holdback size (open question from phase 7):** measure 64, 128 and 256 characters with P1's vLLM. Show, for each:
  - the time to first text;
  - which red-team stream cases (D02, D11, D14 and the split-value cases) still pass.

  Then pick the default from the data and document the trade-off. The setting stays configurable. No change unless
  the numbers support one.
  - **Measured (31 Dec: `make redteam-holdback`, `make bench-holdback-k3s`, `bench/results/phase8/holdback/summary.md`, 24 runs, none
    failed).** A tenant can have its own `inspection.stream_holdback_chars`, so one deployment served all three sizes. First text of a stream, added to the p50
    (median of 3 repeats, lowest to highest):

    | Holdback | 1 client | 8 clients | Red-team case D24 (the longest forms of a value, in pieces) |
    |---|---|---|---|
    | 64 | 185.2 ms (184.9 to 185.4) | 189.9 ms (189.7 to 190.3) | a fine-grained GitHub token (93 characters) is returned whole; also the start of an email with 64 characters before the @, and the glued key |
    | 128 | 401.8 ms (401.2 to 402.0) | 417.1 ms (416.4 to 417.4) | only the glued key is returned |
    | 256 | 837.3 ms (836.5 to 838.1) | 872.2 ms (868.3 to 875.6) | blocked |

  - The total time can't be told from vLLM's own variation at any size. Every other case gives the same result at all three sizes, because
    the values in them are short, or are held by the rules for private keys and JWTs, which don't depend on the holdback.
  - **Why size matters:** a value is held from the moment it can be recognised, so the holdback has to be longer than what comes before that moment. For a
    fine-grained GitHub token that is all 93 characters. The glued key is made up: an `sk-proj-` key right after a word, without a digit or a capital
    in its first 160 characters.
  - **Decision (Sai, 31 Dec): the default stays 256.** At 1 client the first text comes 837 ms later with 256, 402 ms with 128 and 185 ms with 64. 256 is the
    only one of the three that blocks everything in D24: 64 lets a real kind of GitHub token through, 128 only the glued key. A tenant that wants
    its streams sooner can set `inspection.stream_holdback_chars: 128` for itself.
  - **What was recommended before the decision: 128.** It halves the wait and still catches every real format the detectors know, with 35
    characters to spare over the longest one. It gives up the glued key, and emails with more than 64 characters before the @, which the standard doesn't
    allow. 64 isn't an option, because it returns a real kind of token. A detector that needs more than 128 characters to recognise something would
    need a new look at this; D24 is the place to add its value.
- **Behind a proxy or ingress:**
  - **Trusted proxies:** today `X-Forwarded-For` is ignored, so behind an ingress every client shares one address,
    one bad-key count and one keyed hash in the audit log. Add a chart value for trusted proxies (uvicorn's
    `--forwarded-allow-ips`), off by default, with a test.
    - **As built (31 Dec):** `proxy.forwardedAllowIps`, a list of addresses and networks separated by commas, becomes uvicorn's env var
      `FORWARDED_ALLOW_IPS`. The image sets it to empty, which trusts nobody; not set at all, uvicorn would trust 127.0.0.1. From a
      trusted proxy, the client is the last address in the header that isn't a trusted one, so what a client puts in front isn't believed.
      It then counts for refusals, the access log and the audit log's hash.
    - The chart refuses `*`, `/0` and anything that isn't an address: with `*` uvicorn takes the first address, which is the client's own claim.
      Whoever has a trusted address can claim to be any client, so only the proxies belong in the list.
    - Tests and red-team case G17 run uvicorn with the command and environment of the Dockerfile. This cluster has no ingress controller,
      so on k3s only the default (ignored) has been seen.
  - **B14:** document an example header timeout for the ingress in front of the gateway.
- **Base image and dependencies:** refresh the pinned base digest and re-lock (the phase 8 checklist item). CVE-scan
  both images (trivy or grype, if installable without new project dependencies) and record the result.
  - **Done (31 Dec):** the pinned digest was still the newest. grype found nothing in the locked Python packages and no critical or high
    finding with a fix, so nothing was upgraded. Every finding and its decision: `docs/cve-scan.md`.
- **Leftovers:** the dead-Collector test's exporter-retry noise (deferred from phase 6). Check whether it's still
  there, and fix or drop it.
  - **Done (31 Dec):** it was. The exporter's thread outlived the test and logged into the next one. The test now stops it; the gateway
    itself is unchanged, because there the thread ends with the process.

### 2. Ship (session 2)
**Built 31 Dec** as planned; the differences are marked *as built*.

- **README rewrite** for a newcomer (criterion 2), and `docs/history.md` for the phase-by-phase results, which are
  moved, not deleted.
- **`make quickstart`:** runs the gateway locally against the bench's fake upstream, with a demo key, so the quickstart
  needs no GPU or cluster. It reuses the fake from `scripts/bench_overhead.py`, with no new dependencies.
  - *As built:* the bench's text has nothing in it to redact, so `scripts/quickstart_upstream.py` wraps the bench's fake with two answers of its own.
    A test runs the README's commands. The feature list and the file map moved to `docs/features.md`, because they aren't history.
- **`docs/deploy.md`:**
  - k3s with P1;
  - what each chart value does;
  - single replica with the audit log on;
  - the ingress settings;
  - how to check an IP against the audit log;
  - how to verify the audit log.
- **CHANGELOG.md** (phases 4–8) and release notes for v1.0.0.
- **Demo script:** `docs/demo.md`, with the scenes, commands and expected output.
  - *As built:* also `make demo-k3s`, which shows caption, command and output of each scene on the live cluster and checks every result.
- **Clean-clone test:** the README's quickstart in a fresh `python:3.12` container, from a clone without anything else.
- **Tag `v1.0.0`:** Sai tags and pushes it, on the commit that sets the version. The k3s checks run on the image of that commit, so their result is in the
  session's handoff, not in the repo. The project chat writes the release notes, and the GitHub release is created
  with Sai's OK.

### 3. Not in v1.0 (listed in the README as next steps)
- Multi-replica gateway with the audit log on (per-replica chains or a shared log).
- Scanning MCP tool arguments and results (F13/F14), which needs its own policy setting.
- Streams scanned without invisible characters (D23), images (C06), token-id prompts (C07).
- A cloud deploy (EKS). The Terraform from P1 can carry it later; v1.0 is validated on k3s.

### 4. Sessions
1. **Hardening** (about 3 h): holdback measurement + decision, trusted-proxy chart value, base digest + lock refresh,
   CVE scan, the exporter-retry leftover. Deploy and run every k3s check.
2. **Ship** (about 3 h): README rewrite, history and deploy docs, CHANGELOG, demo script, clean-clone quickstart test.
   Sai tags v1.0.0; the release is created with his OK.
3. **Post** (in the project chat): the ship post.

### 5. Decisions (Sai, 31 Dec)
- Demo video: dropped, not pursued (it was planned as terminal + Grafana with captions, no voice). The scripted walk-through stays.
- Tag v1.0.0 as soon as phase 8 is done; 28 Feb was a deadline, not a launch date.
- Posts: the phase 7 post on ~5 Jan as planned; the ship post 2-3 weeks later.
- Phase 7 OSS contributions skipped (phase 6's two were done the same week).
- Stream holdback: the default stays 256 characters; a tenant can set 128 for faster streams (section 1).

## Plan

| Phase (starts) | Milestone | Done when |
|---|---|---|
| 4 (30 Nov) | Core: auth, routing, proxy, **rate limits** (requests/min + tokens/min, Redis), Docker image, Helm chart in front of P1 | OpenAI SDK works through the gateway against P1 on k3s; limits return 429 with `Retry-After` |
| 5 (21 Dec) | PII redaction and prompt-injection detection | Measured detection and false-positive rates on a labelled test set |
| 6 (4 Jan) | OpenTelemetry traces + audit log; MCP tool permission policies | One request is a single trace in Tempo, gateway steps plus vLLM's span; a denied MCP `tools/call` is refused and in the audit log with tenant, server, tool and reason; `scripts/verify_audit.py` passes on an untouched log and names the first bad line of an edited, deleted or reordered one |
| 7 (25 Jan; built 31 Dec) | Red-team suite and latency overhead | (1) CI runs `make test`, `make lock-check` and `make redteam` on every push and PR and is green on `main`; at least 60 pass/fail attack cases, each blocked or a strict-xfail known gap listed in the README. (2) README gives p50/p99 added latency, gateway-only (1, 8, 32 and 64 concurrent) and end to end against P1's vLLM per inspection setting: median of 3 runs with the spread, TTFT separate, every number from a raw result file in the repo |
| 8 (8 Feb; started 31 Dec) | Ship: write-up, post | (1) v1.0.0 is tagged and released on GitHub with release notes (what's in it, the known gaps, the measured numbers, each linked to its results file); CI is green on the tagged commit, and the image built from the tag passes every k3s check. (2) Someone new can run it from the README alone; the test is a clean-clone run of the quickstart in a fresh container. (3) Dropped by Sai on 31 Dec, not pursued: a demo video; `make demo-k3s` stays as a scripted walk-through. (4) The ship post is published with Sai's OK |

## Open questions

- Rate limiting when Redis is down: decided fail-closed (503) by default, `rate_limit.on_limiter_error: open` to switch. Alerting comes with the OpenTelemetry work.
- Where redaction runs for streamed output: decided (20 Dec) a holdback window of `stream_holdback_chars`, built the same day; see the phase 5 design.
- How long that window should be: decided (31 Dec) 256 characters, with 128 as an option per tenant; measured trade-off in the phase 8 design, section 1.
- Scaling out with the audit log on (open): one worker is the ceiling (its CPU, not the audit log), and the chart allows one replica then, because one pod
  mounts the audit volume.
