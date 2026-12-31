# secure-ai-gateway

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
  ~256 characters arriving together. Private keys and JWTs are held until they end. Default: redact. `block` ends the choice with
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
  cut-off or rewritten logs. If an event can't be written, requests get `503` by default. Floods of refusals (bad keys,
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

## Phase 6 results (30 Dec 2026)

Measured on one laptop: Lenovo Legion, AMD Ryzen 9 9955HX3D, NVIDIA RTX 5080 Laptop GPU (16 GB), Windows with WSL2
(Ubuntu 24.04), single-node k3s v1.37.2. vLLM 0.33.0 served Qwen/Qwen3-8B-FP8. Gateway and MCP test server ran from
commit 7466efe. Each check is one run; the times are single requests, not a benchmark (latency overhead comes in
phase 7).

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
| Red-team suite, latency overhead benchmark | Jan 2027 |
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
`values-local.yaml` has three tenants with **public** keys, for the local cluster only.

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
gateway/injection.py  prompt-injection heuristics (named, weighted rules; explainable score)
gateway/app.py        FastAPI app (what you deploy)
gateway/asgi.py       same handlers on plain Starlette (tests)
gateway/keys.py       key generation CLI
evals/                detector evals: seeded PII/secret set, deepset injection set, benign set (make eval)
tests/                unit and proxy tests (fake upstream; real redis-server if installed)
scripts/live_check.py OpenAI SDK check against a running gateway (auth, limits, streaming)
scripts/live_check_inspection.py  same, for input and output inspection
scripts/live_check_mcp.py  MCP SDK client check of the tool rules, against deploy/mcp-demo/server.py
scripts/mcp_check.py  the audit events and traces of those calls
scripts/verify_audit.py  checks an audit log's hash chain and checkpoints
scripts/vllm_forms.py  which unusual request forms vLLM itself accepts (red-team C11, C12)
scripts/bench_overhead.py  latency the gateway adds, against a fake upstream; results in bench/results/
deploy/               tracing backend (Collector, Tempo) and the MCP test server's image and manifests
charts/               Helm chart (k3s); Dockerfile builds the image
docs/design.md        design, threat model, decisions, plan
```

## License

Apache-2.0 (same as the vLLM platform repo).
