# secure-ai-gateway

[![CI](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/actions/workflows/ci.yml)

A security gateway for language models you host yourself. A model server such as vLLM answers anybody who can reach it, as often as they
like, and keeps no record of who asked for what. This gateway sits in front of it and speaks the same OpenAI API. It checks who is calling,
limits how much they use, looks for secrets and personal data in both directions, and keeps an audit log that shows later changes.
Teams can then share one GPU without trusting each other. Applications change only their base URL and key.

- [Quickstart](#quickstart): no GPU or cluster needed
- [Deploy on k3s](#deploy-on-k3s)
- [What it protects against, and what it doesn't](#what-it-protects-against)
- [Results](#results)

## How it works

```mermaid
flowchart LR
    app["App or agent<br/>(OpenAI SDK, MCP client)"]
    subgraph gateway["secure-ai-gateway"]
        direction TB
        auth["API key: which team?"] --> limits["Allowed models,<br/>requests and tokens per minute"]
        limits --> input["Request: secrets, personal data,<br/>prompt injection"]
        output["Answer: secrets,<br/>personal data"]
    end
    app --> auth
    input --> vllm["Model server<br/>(vLLM)"]
    vllm --> output
    output --> app
    limits -- "tool rules" --> mcp["MCP servers"]
    limits <--> redis[("Redis:<br/>rate limits")]
    gateway -. "every decision" .-> audit[("Audit log,<br/>hash chain")]
    gateway -. "traces, audit checkpoints" .-> otel["OpenTelemetry<br/>Collector"]
```

Each team ("tenant") has its own key, models, limits and inspection rules. A request that fails a check is refused before it reaches the
model. Answers are checked as well, also while they are being streamed. Tool calls over MCP, the protocol agents use to call tools, take the
same way in, but have rules about which team may use which tool instead of a content check.

[Every feature in detail](docs/features.md) · [design and threat model](docs/design.md)

## Quickstart

You need git, make, curl and Python 3.12 (on Ubuntu also the package `python3-venv`). This runs the gateway in front of a fake model that knows two answers.

```bash
git clone https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway && cd secure-ai-gateway
python3 -m venv .venv
make install        # the locked versions, into .venv
make quickstart     # prints a demo key and the requests below; Ctrl+C stops it
```

In a second terminal:

```bash
export GATEWAY_KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters
```

**1. A normal answer**

```bash
curl -s http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' \
  -d '{"model": "demo", "messages": [{"role": "user", "content": "Hello"}]}'
```
```
{... "message": {"role": "assistant", "content": "Hello from the quickstart's fake model. Your request passed the gateway."} ...}
```

**2. A secret in the request: refused.** The key is the example from AWS's documentation.

```bash
curl -s http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' \
  -d '{"model": "demo", "messages": [{"role": "user", "content": "My key is AKIAIOSFODNN7EXAMPLE"}]}'
```
```
{"error":{"message":"Request blocked by content policy: it contains aws_access_key. Remove it and retry.", ... "code":"content_blocked", ...}}
```

**3. An email address in a streamed answer: redacted.** The fake model sends `priya.nair@example.com`, split over several pieces.

```bash
curl -sN http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' \
  -d '{"model": "demo", "stream": true, "messages": [{"role": "user", "content": "Who is the contact?"}]}'
```
```
data: {... "delta":{"content":"Please write to [EMAIL_1], she looks after the north rack."} ...}
```

The first terminal shows the gateway's log: who asked, what was found and how it ended, without the text itself. To use a real model instead,
see [running it locally](docs/deploy.md#locally-in-front-of-a-real-model).

## Deploy on k3s

With Docker, Helm, k3s, and my [vLLM platform](https://github.com/S-Rajasekhar-Reddy/llm-inference-platform) running in the cluster:

```bash
make deploy           # builds the image, imports it into k3s (asks for sudo), installs the Helm chart
make live-check-k3s   # the OpenAI SDK through the gateway: limits, usage, refusals
```

The keys in the chart's local values are public, so they are for a laptop only. [docs/deploy.md](docs/deploy.md) covers your own keys, every chart
value, running behind an ingress, the audit log, and rolling back. It has been run on a single-node k3s only, not in a cloud.

## What it protects against

| Risk | What the gateway does |
|---|---|
| Anybody can use the model | API keys per team, stored only as hashes. A team sees and calls only its own models |
| One team uses up the GPU | Requests and tokens per minute for each team; a size and time limit for each request |
| Secrets or personal data reach the model | Requests with secrets are refused; emails, phone numbers, cards and Indian ID numbers are replaced by placeholders |
| They come back in an answer | The same check on answers, also in streams. An answer it can't read is withheld |
| Instructions hidden in a prompt | 17 rules score the text. By default they only flag it; a team can be set to refuse. Weak on its own, see below |
| An agent calls a dangerous tool | Allow and deny lists for MCP tools, per team. A tool no rule names is refused |
| "We never sent that" | An audit log in which every line depends on the one before; a changed or missing line shows |

### What it doesn't protect against

**Prompt injection is mostly missed.** On test prompts it had never seen, the rules caught 17 of 60 attacks (28.3%), and flagged none of 56 harmless ones. They
catch copied attacks, not reworded ones. Don't rely on them alone.

**13 known gaps.** The red-team suite attacks the gateway on every push. These attacks get through today, and
[each has its reason](docs/history.md#red-team-suite):

- **In requests:** a secret in an image (C06), sent as token ids (C07), in base64 or another encoding (C08), or split over two messages (C15).
- **In answers:** a value in tool-call arguments (D09), spelled out or encoded (D10), or split over two fields (D12). In streams only: a private key
  in short numbered lines (D21), or a value with invisible characters in it (D23).
- **MCP:** a tool name in other letter case that a deny rule doesn't match (F03); secrets in tool arguments (F13); secrets or instructions in tool
  results (F14).
- **Connections:** a client that never finishes its headers (B14). The proxy in front needs a
  [time limit](docs/deploy.md#a-time-limit-for-headers).

It doesn't judge whether the model's answers are true or safe, and has no user accounts: a key belongs to a team or an application.

## Results

| Question | Result | Source |
|---|---|---|
| Do the controls hold? | 103 attacks: 90 blocked, 13 known gaps | [Scorecard](redteam/results/scorecard.md) |
| Are secrets and personal data found? | 96.2% found, and 98.0% of what was flagged was right, on 3,160 synthetic samples | [Detector eval](evals/results/pii.md) |
| Is prompt injection found? | 28.3% found, no false alarms, on a public test set of 116 prompts | [Injection eval](evals/results/injection.md) |
| How much time does it add? | 4.9 ms per request with everything on (median, 1 client), 5.6 ms with 8 | [102 runs, fake model](bench/results/phase7/overhead/summary.md) |
| And with a real model? | Whole answers: no difference that stands out from the model's own variation. Streams: the first text comes 873 ms later (1 client), the end doesn't | [63 runs, vLLM](bench/results/phase7/e2e/summary.md) |
| Why do streams start later? | The gateway holds back 256 characters, to catch values split over pieces. 128 would halve the wait and catch slightly less; a team can choose it | [24 runs, vLLM](bench/results/phase8/holdback/summary.md) |
| How much can one gateway take? | 347 requests per second at 64 clients with everything on. Then its one process is full | [102 runs, fake model](bench/results/phase7/overhead/summary.md) |
| Known flaws in the image? | 153, all from the base image, none in the locked Python packages. No critical or high one has a fix | [CVE scan](docs/cve-scan.md) |

Everything was measured on one laptop (AMD Ryzen 9 9955HX3D, RTX 5080 Laptop GPU with 16 GB, WSL2), so compare the figures with each other, not with other
hardware.

## Run the tests

```bash
make test      # unit and proxy tests; a few are skipped without a redis-server binary
make redteam   # the attacks; rewrites redteam/results/scorecard.md
make eval      # detection rates; rewrites evals/results/
```

[CI](.github/workflows/ci.yml) runs the first two on every push to `main` and every pull request, checks the locked dependencies, lints the chart, and
fails if the gateway adds more than 30 ms. The checks against a real cluster are in [docs/deploy.md](docs/deploy.md), the longer benchmarks in the
[history](docs/history.md#run-it-again).

## What's next

Not in v1.0:

- More than one gateway while the audit log is on
- Checking MCP tool arguments and results (F13, F14)
- Invisible characters in streams (D23), images (C06), token ids (C07)
- Running it in a cloud (EKS)

## Phase 7 results (Dec 2026)

A red-team suite that runs in CI, and the time the gateway adds. 103 attacks, two of them added in phase 8: 90 blocked, 13 known gaps. Added time at the
median: 4.9 ms with 1 client and everything on, against a fake model; with vLLM on k3s, total times couldn't be told from the model's own variation, and
the first text of a stream came 873 ms later.

All tables, the reason for each gap, and how to read the numbers: [docs/history.md](docs/history.md#phase-7-results-dec-2026).

## Phase 6 results (30 Dec 2026)

Checked on k3s: one request is one trace from the gateway into vLLM; an audit log with an edited, deleted, moved or cut-off line fails verification, with the
line named; an MCP tool that a team may not use is refused, never reaches the server, and is in the audit log.

The measurements: [docs/history.md](docs/history.md#phase-6-results-30-dec-2026).

## Repo map

| Path | What |
|---|---|
| [gateway/](gateway) | The gateway (Python, FastAPI). [File by file](docs/features.md#code-file-by-file) |
| [charts/](charts/secure-ai-gateway), [deploy/](deploy) | Helm chart; tracing backend and MCP test server for k3s |
| [tests/](tests), [redteam/](redteam), [evals/](evals) | Unit tests, attacks, detection rates |
| [scripts/](scripts), [bench/](bench/results) | Quickstart, live checks, audit verifier, benchmarks and their raw results |
| [docs/](docs) | [Features](docs/features.md), [deployment](docs/deploy.md), [design](docs/design.md), [history](docs/history.md), [demo](docs/demo.md), [CVE scan](docs/cve-scan.md); [changelog](CHANGELOG.md) |

## License

[Apache-2.0](LICENSE)
