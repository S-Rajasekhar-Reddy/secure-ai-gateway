#!/usr/bin/env bash
# Phase 4 "done" check: run scripts/live_check.py against the gateway deployed on k3s.
# Uses the public `livecheck` tenant from values-local.yaml (4 requests/min, 4000 tokens/min).
set -euo pipefail
# The interpreter on this machine: make passes PY; run directly, the repo's virtualenv if there is one.
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
PORT=${PORT:-18080}
MODEL=${MODEL:-Qwen/Qwen3-8B-FP8}

# Fresh minute for the livecheck tenant: delete its buckets in the bundled Redis.
kubectl -n "$NAMESPACE" exec "deploy/$RELEASE-redis" -- sh -c \
  'redis-cli -a "$REDIS_PASSWORD" --no-auth-warning --scan --pattern "sag:rl:livecheck:*" | xargs -r redis-cli -a "$REDIS_PASSWORD" --no-auth-warning del >/dev/null'

kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >/tmp/sag-pf.log 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 1 20); do curl -sf "localhost:$PORT/healthz" >/dev/null && break; sleep 0.5; done

GATEWAY_URL="http://localhost:$PORT/v1" MODEL="$MODEL" \
GATEWAY_KEY=sk-gw-livecheck-local-only-do-not-use-in-shared-clusters \
  "$PY" scripts/live_check.py
