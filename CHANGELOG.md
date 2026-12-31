# Changelog

Dates are the days the work was finished. Results and measurements: [docs/history.md](docs/history.md).

## 1.0.0 (31 Dec 2026)

Phase 8: made ready for others to use.

- `make quickstart`: the gateway in front of a fake model, without a GPU, a cluster or Redis
- `make demo-k3s` and [docs/demo.md](docs/demo.md): five scenes on a live cluster
- New README; [deployment guide](docs/deploy.md); phase results moved to [docs/history.md](docs/history.md)
- `inspection.stream_holdback_chars` can be set per tenant. The default stays 256 characters, after measuring 64, 128 and 256
- `proxy.forwardedAllowIps` in the chart: which proxies may say who the client is. By default none, and `X-Forwarded-For` is ignored
- CVE scan of both images, with a decision for every critical and high finding ([docs/cve-scan.md](docs/cve-scan.md))
- Two more red-team cases (D24, G17): 103 in all, 90 blocked and 13 known gaps

## Phase 7 (31 Dec 2026)

Red-team suite and latency.

- `make redteam`: attacks on the gateway's own controls, run in CI with the unit tests. A known gap that closes unnoticed fails the run
- Benchmarks of the added latency, with a fake model and with vLLM on k3s
- Closed because of the attacks, among others:
  - every string of a request is scanned, not only messages; content parts the gateway can't read are refused
  - values written with look-alike, full-width or invisible characters are found
  - private keys and JWTs in streams are held until they end; answers and stream events that can't be read are withheld
  - a time limit for reading a request body (408); connections close after an early refusal
  - the model stops working when the client leaves
  - repeated refusals are counted in the audit log instead of filling it; client addresses are in it only as a keyed hash
- Audit checkpoints are sent again until the Collector has taken them; alerts for a disk that is filling up

## Phase 6 (30 Dec 2026)

Traces, audit log, tool rules.

- OpenTelemetry traces: one request is one trace, from the gateway into vLLM
- Audit log with a hash chain, checkpoints outside the gateway's reach, and `scripts/verify_audit.py`
- MCP proxy (`POST /mcp/<server>`, protocol 2026-07-28) with allow and deny lists for tools, per tenant
- Every request is finished once in the logs and limits, even if the client leaves early
- Locked dependencies with hashes; base image pinned by digest

## Phase 5 (20 Dec 2026)

Content inspection.

- Secrets and personal data in requests and answers, streams included: redact, block or flag, per tenant
- 17 prompt-injection rules with an explainable score; flag by default
- `make eval`: detection rates on labelled data

## Phase 4 (28 Nov 2026)

The core.

- API keys per tenant, stored as hashes; model access per tenant; routing to backends
- Proxy for chat and text completions, streams included
- Requests and tokens per minute per tenant, in memory or in Redis
- Container image and Helm chart for k3s, with an optional lock that lets only the gateway reach vLLM
