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
./00-preflight.sh                              # read-only checks
MODEL=Qwen/Qwen3-8B-FP8 ./01-install.sh        # accepts existing Gateway API CRDs v1.6.x
MODEL=Qwen/Qwen3-8B-FP8 ./02-run-matrix.sh     # #1754: 6 cases, non-streaming
MODEL=Qwen/Qwen3-8B-FP8 N=60 ./03-stream-race.sh   # #1786: streamed trials + probes
MODEL=Qwen/Qwen3-8B-FP8 ./04-warn-attribution.sh   # which requests log "Invalid hits_addend" (A/B valid, see C below)
MODEL=Qwen/Qwen3-8B-FP8 ./05-rejected-only.sh      # rejected requests only, one fresh Envoy process
./99-cleanup.sh && (cd ~/secure-ai-gateway && make deploy)   # when done
```

## Reading the result
The example allows 10 input tokens/hour per `x-tenant-id`, charged after the response. The fake upstream
reports 1 prompt token per request, so remaining should go 10, 9, 8, 7. vLLM reports the real count
(more than 10 for the test prompt), so with working accounting the second vLLM request gets 429.
`NOT applied` = remaining stays 10 and every request succeeds (the #1754 symptom).

## Results (28 Nov 2026)
Posted: [#1786 comment](https://github.com/theagentrouter/agent-router/issues/1786#issuecomment-7239047117),
[#1754 comment](https://github.com/theagentrouter/agent-router/issues/1754#issuecomment-7239054455).

| Test | Log | Result |
|---|---|---|
| #1754 matrix (non-streaming) | `matrix-20261128T114624.log` | All 6 cases charged: the second request per tenant got 429. Does not reproduce on v1.3.0 + EG v1.10.0. |
| #1786 streaming, 60 trials | `stream-race-20261128T115438.log` | 60/60 streams complete, 60/60 costs charged. Envoy logged 3 `Invalid hits_addend` lines during the run (power-of-2 sampled, so more events). |
| Successful requests | `warn-attribution-1795867159.log`, phases A and B | 8 non-streaming + 8 streaming, fresh Envoy each: **0** warning lines. |
| Rejected requests | `rejected-only-1795867605.log` | 8 requests rejected with 429: **6** lines = 32–63 events, consistent with 8 requests x 5 response-cost rules = 40. |

Notes for reading the logs:
- Envoy logs this warning with `ENVOY_LOG_EVERY_POW_2`: n events give floor(log2 n)+1 lines. The
  `(8 events -> 4 lines)` hint printed by the scripts assumed one event per request; each rejected request
  actually triggers one per response-cost rule (5 in the example), hence 6 lines.
- **Phase C in `warn-attribution-1795867159.log` is invalid:** that run started at 11:59:19 UTC and phase C
  ran after 12:00 UTC. The example's limits are per hour in fixed UTC windows, so every tenant's budget had
  reset and no request was rejected (all 200). `05-rejected-only.sh` replaces it and refuses to start within
  5 minutes of the hour.
- `rejected-only-*.log` shows no access-log lines for the 429s: the grep looked for `ACCESS code=429` and
  found none. The warning counts don't depend on it.
