#!/usr/bin/env bash
#   MODEL=Qwen/Qwen3-8B-FP8 ./02-run-matrix.sh
set -euo pipefail
MODEL=${MODEL:?set MODEL}
HERE=$(cd "$(dirname "$0")" && pwd)
SVC=$(kubectl -n envoy-gateway-system get svc \
  -l gateway.envoyproxy.io/owning-gateway-name=envoy-ai-gateway-token-ratelimit,gateway.envoyproxy.io/owning-gateway-namespace=default \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n envoy-gateway-system port-forward "svc/$SVC" 18090:80 >/tmp/aigw-pf.log 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null' EXIT
sleep 3
python "$HERE/matrix.py" http://localhost:18090 "$MODEL" | tee "$HERE/matrix-$(date +%Y%m%dT%H%M%S).log"
