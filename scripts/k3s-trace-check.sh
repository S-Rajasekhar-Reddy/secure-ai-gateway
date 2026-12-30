#!/usr/bin/env bash
# Phase 6 check: one request = one trace in Tempo, from the gateway into vLLM (scripts/trace_check.py).
# Uses the public `demo` tenant from values-local.yaml. Needs `make observability-up` and a gateway deployed
# with config.tracing.otlp_endpoint set.
set -euo pipefail
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
OBS_NS=${OBS_NS:-monitoring}
PORT=${PORT:-18082}
TEMPO_PORT=${TEMPO_PORT:-13200}
MODEL=${MODEL:-Qwen/Qwen3-8B-FP8}

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >/tmp/sag-pf-trace.log 2>&1 & pids+=($!)
kubectl -n "$OBS_NS" port-forward svc/tempo "$TEMPO_PORT:3200" >/tmp/sag-pf-tempo.log 2>&1 & pids+=($!)
for url in "localhost:$PORT/healthz" "localhost:$TEMPO_PORT/ready"; do
  for _ in $(seq 1 20); do curl -sf "$url" >/dev/null && break; sleep 0.5; done
done

GATEWAY_URL="http://localhost:$PORT/v1" TEMPO_URL="http://localhost:$TEMPO_PORT" MODEL="$MODEL" \
GATEWAY_KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters \
  python scripts/trace_check.py
