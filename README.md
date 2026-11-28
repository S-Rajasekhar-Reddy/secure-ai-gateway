# secure-ai-gateway

An OpenAI-compatible security gateway for self-hosted LLMs. It puts identity, limits, data-loss
controls and an audit trail in front of a model server, so teams can share one GPU deployment safely.

**Status: v0.1, work in progress (started 28 Nov 2026).** Built so far: API-key auth, per-tenant
model access, routing, and streaming proxy to vLLM. Next: per-tenant rate limits, then a Docker image
and Helm chart in front of my [vLLM platform](https://github.com/S-Rajasekhar-Reddy/llm-inference-platform).

Design and threat model: [docs/design.md](docs/design.md).

## What it does (v0.1)

- **Auth:** `Authorization: Bearer sk-gw-…` keys, 256-bit random, stored only as SHA-256 hashes.
- **Per-tenant model access:** each tenant sees and calls only its own models; unknown and forbidden models get the same 404.
- **Routing:** public model names map to upstream backends, with optional renaming.
- **Proxy:** `/v1/chat/completions`, `/v1/completions` and `/v1/models`, including streamed (SSE) responses.
- **Input limits:** JSON only, body size cap enforced while reading.
- **Request smuggling guard:** the body is parsed once and re-serialized before forwarding, so the backend sees exactly what was checked.
- **Logs:** one JSON line per request with tenant, model, status and timings; never prompts, completions or keys.

## Roadmap

| Milestone | Target |
|---|---|
| Rate limits (requests and tokens per minute, Redis), Docker image, Helm chart on k3s | Dec 2026 |
| PII redaction, prompt-injection detection | Dec 2026 |
| OpenTelemetry audit logs, MCP tool permission policies | Jan 2027 |
| Red-team suite, latency overhead benchmark | Jan 2027 |
| v1.0 | Feb 2027 |

## Run it

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q                                    # 42+ tests; no model server needed

cp config/gateway.example.yaml config/gateway.yaml
python -m gateway.keys new                   # prints a key once, and its hash for the config
kubectl port-forward svc/vllm 8000:8000 &    # P1's vLLM, or any OpenAI-compatible server
# in config/gateway.yaml set base_url: http://localhost:8000
GATEWAY_CONFIG=config/gateway.yaml uvicorn gateway.app:app --port 8080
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

## Layout

```
gateway/config.py     config schema and validation (upstreams, models, tenants)
gateway/auth.py       API-key authentication
gateway/handlers.py   request handling and streaming proxy
gateway/app.py        FastAPI app (what you deploy)
gateway/asgi.py       same handlers on plain Starlette (tests)
gateway/keys.py       key generation CLI
tests/                unit and proxy tests against a fake upstream
docs/design.md        design, threat model, decisions, plan
```

## License

Apache-2.0 (same as the vLLM platform repo).
