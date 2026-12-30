#!/usr/bin/env bash
# Phase 5 check: run scripts/live_check_inspection.py against the gateway deployed on k3s.
# Uses the public `demo` tenant from values-local.yaml (60 requests/min), so it can run right after
# `make live-check-k3s` without waiting for the livecheck tenant's minute to reset.
set -euo pipefail
# The interpreter on this machine: make passes PY; run directly, the repo's virtualenv if there is one.
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
PORT=${PORT:-18081}
MODEL=${MODEL:-Qwen/Qwen3-8B-FP8}

kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >/tmp/sag-pf-inspection.log 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 1 20); do curl -sf "localhost:$PORT/healthz" >/dev/null && break; sleep 0.5; done

GATEWAY_URL="http://localhost:$PORT/v1" MODEL="$MODEL" \
GATEWAY_KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters \
  "$PY" scripts/live_check_inspection.py
echo
echo "Gateway log lines for these requests (inspection fields only, never content):"
kubectl -n "$NAMESPACE" logs "deploy/$RELEASE" --since=2m | grep -E '"(input_findings|output_findings|injection_score)"' | tail -8 || true
