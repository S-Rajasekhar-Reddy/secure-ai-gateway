# secure-ai-gateway: design

Status: v0.1 (28 Nov 2026). Phase 4 of the plan, part 1 built: auth, routing, proxy.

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
                      later: Redis (shared rate-limit counters across replicas)
```

Request path for `/v1/chat/completions` and `/v1/completions`:

1. Request id: keep the caller's `X-Request-ID` if it is safe to log (`[A-Za-z0-9._-]{1,64}`), else mint one.
2. Authenticate `Authorization: Bearer sk-gw-…` → tenant (401 otherwise).
3. Require `Content-Type: application/json` (415) and enforce the body limit (413), both from the
   declared length and while streaming the body in.
4. Parse JSON; require an object with a string `model` (400).
5. Authorize: the model must be in the tenant's list (404, same response as an unknown model).
6. Route: model → upstream, optionally renaming the model for the upstream.
7. Forward a **re-serialized** body with fresh headers. The client's key is never forwarded; the
   upstream's own key (if any) comes from an env var.
8. Stream the response back unchanged (SSE included), passing only `content-type` and `cache-control`.
9. One JSON access-log line per request: request id, tenant, model, status, timings, bytes. No prompts, completions or keys.

Errors use the OpenAI error shape (`{"error": {"message", "type", "code"}}`) plus `request_id`.

## Threat model (STRIDE, v1 scope)

| Threat | Example | Control | Status |
|---|---|---|---|
| Spoofing | Calling without a key, guessing keys | 256-bit random keys, stored as SHA-256 only; uniform 401 | v0.1 |
| Tampering | Duplicate JSON keys or parser differences so the backend sees a different `model` than the gateway checked | Parse once, forward the re-serialized body | v0.1 |
| Tampering | Prompt injection in user input or retrieved content | Injection detection on input (flag/block) | Phase 5 |
| Repudiation | "We never sent that request" | Request ids end to end; audit log per request | v0.1 ids; audit Phase 6 |
| Information disclosure | Model enumeration across tenants | Same 404 for unknown and not-allowed models; `/v1/models` lists only the tenant's | v0.1 |
| Information disclosure | Secrets or PII in prompts and logs | Logs exclude prompts and keys; PII redaction on input/output | v0.1 logs; redaction Phase 5 |
| Information disclosure | Backend details leaking (server headers, stack traces) | Response header allow-list; generic upstream errors | v0.1 |
| Denial of service | Huge bodies, request floods, token-heavy prompts | Body limit; per-tenant requests/min and tokens/min | v0.1 body limit; limits next |
| Denial of service | Slow upstream holding connections | Connect/read timeouts → 504 | v0.1 |
| Elevation of privilege | Tenant reaching a model or tool it shouldn't | Per-tenant model allow-list; MCP tool permission policies | v0.1 models; MCP Phase 6 |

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
| Rate-limit counters in Redis (planned) | Correct across multiple gateway replicas | One more component; fail-open vs fail-closed to decide |

## Plan

| Phase (starts) | Milestone | Done when |
|---|---|---|
| 4 (30 Nov) | Core: auth, routing, proxy, **rate limits** (requests/min + tokens/min, Redis), Docker image, Helm chart in front of P1 | OpenAI SDK works through the gateway against P1 on k3s; limits return 429 with `Retry-After` |
| 5 (21 Dec) | PII redaction and prompt-injection detection | Measured detection and false-positive rates on a labelled test set |
| 6 (4 Jan) | OpenTelemetry traces + audit log; MCP tool permission policies | A request is traceable end to end; denied tool calls are logged |
| 7 (25 Jan) | Red-team suite and latency overhead | Attack suite in CI; added p50/p99 latency vs direct-to-vLLM published |
| 8 (8 Feb) | Ship: write-up, demo video, post | v1.0 tag, target ~28 Feb |

## Open questions

- Rate limiting when Redis is down: fail open (availability) or fail closed (cost and abuse control)? Leaning fail-closed per tenant, with an alert.
- Token limits need completion token counts on streamed responses: use `stream_options.include_usage` (vLLM supports it) and charge after the stream ends, with an estimate up front.
- Where redaction runs for streamed output: buffer a sliding window or redact per chunk.
