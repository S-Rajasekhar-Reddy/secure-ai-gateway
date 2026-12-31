# What the gateway does, in detail

The short version is in the [README](../README.md); the reasons are in the [design](design.md).

## Features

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
  listed ([evals/results/pii.md](../evals/results/pii.md)). Synthetic data, so a baseline, not a guarantee.
- **Output inspection:** model output is scanned with the same detectors, including Qwen3's thinking text
  (`reasoning_content`). Non-streamed responses are scanned whole; streams through a holdback window
  (256 characters by default) so values split across chunks are still caught, at the cost of the first
  ~256 characters arriving together ([measured](history.md#how-to-read-the-two)). Whole responses are also scanned with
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
  keyed hash. Limits are listed in the [design](design.md).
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

## Code, file by file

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
scripts/k3s-demo.sh   make demo-k3s: the five scenes of docs/demo.md
scripts/quickstart.py  make quickstart: the gateway in front of a fake model (quickstart_upstream.py)
scripts/vllm_forms.py  which unusual request forms vLLM itself accepts (red-team C11, C12)
scripts/bench_overhead.py  latency the gateway adds, against a fake upstream; results in bench/results/
scripts/bench_e2e.py  the same with P1's vLLM on k3s; bench_e2e_load.py is its load, run as a Job in the cluster
deploy/               tracing backend (Collector, Tempo) and the MCP test server's image and manifests
charts/               Helm chart (k3s); Dockerfile builds the image
docs/design.md        design, threat model, decisions, plan
docs/deploy.md        deployment, every chart value, operations
docs/history.md       results of each phase
docs/cve-scan.md      known flaws in the images (grype), with a decision for each
```
