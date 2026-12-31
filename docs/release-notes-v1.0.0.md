# secure-ai-gateway v1.0.0

First release. A security gateway for language models you host yourself: it sits in front of a model server such as vLLM, speaks the same
OpenAI API, and adds API keys, limits, content checks, tool rules and an audit log.

Try it without a GPU or a cluster: [quickstart](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/README.md#quickstart).

*The demo video will be linked here after the release. Until then: [the demo's five scenes](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/demo.md).*

## What's in it

- **Access:** API keys per team, stored as hashes. Each team sees only its own models. Requests and tokens per minute for each team.
- **Secrets and personal data:** checked in requests and in answers, streams included. Redact, refuse or only log, per team.
- **Prompt injection:** 17 rules that score a request. They only flag it unless a team is set to refuse.
- **Agents:** an MCP proxy (protocol 2026-07-28) with allow and deny lists for tools, per team. A tool no rule names is refused.
- **Audit log:** each line depends on the one before, so an edited, deleted or moved line shows. Checkpoints outside the gateway's reach
  also show lines cut off at the end.
- **Traces:** one request is one OpenTelemetry trace, from the gateway into vLLM.
- **Helm chart** for k3s, a red-team suite that runs in CI, and benchmarks with their raw results.

[Every feature in detail](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/features.md)

## What was measured

All on one laptop (AMD Ryzen 9 9955HX3D, RTX 5080 Laptop GPU with 16 GB, WSL2), vLLM 0.33.0 with Qwen3-8B-FP8.

| | Result | Source |
|---|---|---|
| Red-team suite | 103 attacks: 90 blocked, 13 known gaps | [scorecard](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/redteam/results/scorecard.md) |
| Secrets and personal data | 98.0% precision, 96.2% recall on 3,160 synthetic samples | [eval](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/evals/results/pii.md) |
| Prompt injection | 28.3% recall (17 of 60), no false positives (0 of 56) on a public test set | [eval](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/evals/results/injection.md) |
| Added time, fake model | 4.9 ms with 1 client, 5.6 ms with 8 (median, everything on) | [102 runs](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/bench/results/phase7/overhead/summary.md) |
| Most one gateway answered | 347 requests per second at 64 clients (fake model, everything on); its one process is full | [102 runs](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/bench/results/phase7/overhead/summary.md) |
| Added time, vLLM | Total time: can't be told from vLLM's own variation. First text of a stream: 873 ms later with 1 client | [63 runs](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/bench/results/phase7/e2e/summary.md) |
| Stream holdback | First text 185, 402 and 837 ms later with 64, 128 and 256 characters (1 client). Default 256; can be set per team | [24 runs](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/bench/results/phase8/holdback/summary.md) |

## Known gaps

These 13 attacks from the red-team suite get through. The [scorecard](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/redteam/results/scorecard.md) and the
[history](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/history.md#red-team-suite) say why each is open.

| Case | What gets through |
|---|---|
| B14 | A client that never finishes its headers keeps a connection open. Set a [time limit at the ingress](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/deploy.md#a-time-limit-for-headers) |
| C06 | A secret in an image |
| C07 | A prompt sent as token ids |
| C08 | A secret in base64, hex or URL encoding |
| C15 | A secret split over two messages |
| D09 | A secret in the tool-call arguments of an answer |
| D10 | An answer that spells a value out, puts separators in it, or encodes it |
| D12 | An answer with one half of a value in each of two fields or choices |
| D21 | In a stream: a private key in short, numbered lines |
| D23 | In a stream: a value with invisible characters in it |
| F03 | An MCP tool name in other letter case, or with `-` for `_`, that a deny rule doesn't match |
| F13 | A secret in MCP tool arguments |
| F14 | A secret, or instructions to the model, in MCP tool results and descriptions |

Besides these, the prompt-injection rules miss most attacks that aren't copied word for word (28.3% recall). Don't rely on them alone.

## Known flaws in the images

grype found 153 in each image on 31 Dec 2026: 2 critical, 23 high, 88 medium, 9 low, 29 negligible, 2 unknown. All are in the base image,
none in the locked Python packages. No critical or high finding has a fix. The flaws in Python 3.12 and pip are fixed in newer versions,
which this image doesn't use. [Every finding, and why it is accepted](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/cve-scan.md)

## Deploying and upgrading

- [Deployment guide](https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/docs/deploy.md). It has been run on a single-node k3s, not in a cloud. The ingress settings are untested.
- The keys in `values-local.yaml` and in the example config are public. Make your own before anybody else can reach the gateway.
- With the audit log on, the chart allows one replica.
- There is no earlier release. Compared with the last commits before it, the gateway's code differs only in its version number, which also
  appears in new audit files and in traces.
