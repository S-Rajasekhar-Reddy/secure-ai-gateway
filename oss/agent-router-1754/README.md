# agent-router #1754 repro: token cost not applied with a real vLLM backend

Issue: https://github.com/theagentrouter/agent-router/issues/1754 (open, `bug`, `area/quota`, reopened by a maintainer).
Symptom: with token-based rate limiting, `x-ratelimit-remaining` never decreases when the backend is a
real vLLM server, while the project's fake test upstream works.

The reporter changed two things at once: fake upstream → real vLLM, **and** FQDN `Backend` → IP `Backend`.
This kit separates them, and also varies vLLM response time (the "race" theory in the thread):

| Case | Backend | Endpoint | Response time |
|---|---|---|---|
| fake-fqdn | test upstream | FQDN (example as shipped) | fast |
| fake-ip | test upstream | pod IP | fast |
| vllm-fqdn-short / -long | P1 vLLM | Service FQDN | max_tokens 1 / 200 |
| vllm-ip-short / -long | P1 vLLM | pod IP (reporter's setup) | max_tokens 1 / 200 |

Versions: agent-router **v1.3.0** + Envoy Gateway **v1.10.0** (supported pair), example files from the
v1.3.0 tag (identical to `main` on 27 Nov 2026). Cluster: k3s v1.37.2+k3s1, single node (WSL2), vLLM 0.33.0.
Gateway API CRDs: v1.6.3 standard channel, preinstalled by k3s (tested pair uses v1.6.1).

## Run
```bash
./00-preflight.sh                          # read-only; paste the output
MODEL=Qwen/Qwen3-8B-FP8 ./01-install.sh    # stops if foreign Gateway API CRDs are present
MODEL=Qwen/Qwen3-8B-FP8 ./02-run-matrix.sh # writes matrix-<time>.log
./99-cleanup.sh && (cd ~/secure-ai-gateway && make deploy)   # when done
```

## Reading the result
The example allows 10 input tokens/hour per `x-tenant-id`, charged after the response. The fake upstream
reports 1 prompt token per request, so remaining should go 10, 9, 8, 7. vLLM reports the real count
(more than 10 for the test prompt), so with working accounting the second vLLM request gets 429.
`NOT applied` = remaining stays 10 and every request succeeds (the #1754 symptom).
