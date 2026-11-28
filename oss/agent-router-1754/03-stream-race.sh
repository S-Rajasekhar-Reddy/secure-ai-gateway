#!/usr/bin/env bash
# agent-router #1786: streaming rate-limit race. Runs N streamed trials, then counts Envoy's
# "Invalid hits_addend" warnings for the same window.
#   MODEL=Qwen/Qwen3-8B-FP8 N=60 ./03-stream-race.sh
set -euo pipefail
MODEL=${MODEL:?set MODEL}
N=${N:-60}
HERE=$(cd "$(dirname "$0")" && pwd)
SEL=gateway.envoyproxy.io/owning-gateway-name=envoy-ai-gateway-token-ratelimit,gateway.envoyproxy.io/owning-gateway-namespace=default
SVC=$(kubectl -n envoy-gateway-system get svc -l "$SEL" -o jsonpath='{.items[0].metadata.name}')
POD=$(kubectl -n envoy-gateway-system get pod -l "$SEL" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
kubectl -n envoy-gateway-system port-forward "svc/$SVC" 18090:80 >/tmp/aigw-pf.log 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null' EXIT
sleep 3
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
LOG="$HERE/stream-race-$(date +%Y%m%dT%H%M%S).log"
python "$HERE/stream_race.py" http://localhost:18090 "$MODEL" "$N" | tee "$LOG"
sleep 2
echo
echo "== Envoy warnings since $START (pod $POD, container envoy)" | tee -a "$LOG"
kubectl -n envoy-gateway-system logs "$POD" -c envoy --since-time="$START" > "$LOG.envoy" 2>&1 || true
echo "Invalid hits_addend: $(grep -c 'Invalid hits_addend' "$LOG.envoy" || true)" | tee -a "$LOG"
grep -m3 'Invalid hits_addend' "$LOG.envoy" | tee -a "$LOG" || true
echo "(full envoy log: $LOG.envoy)"
