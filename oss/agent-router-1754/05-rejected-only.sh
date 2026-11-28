#!/usr/bin/env bash
# Do 429-rejected requests cause Envoy's "Invalid hits_addend" warning? (agent-router #1786 evidence)
# One fresh Envoy process: 8 successful requests (shown to cause 0 warnings), then 8 requests from the
# same tenants, which must be rejected with 429. Warnings are logged on the 1st, 2nd, 4th, 8th occurrence,
# so 8 events -> 4 lines.
#   MODEL=Qwen/Qwen3-8B-FP8 ./05-rejected-only.sh
set -euo pipefail
MODEL=${MODEL:?set MODEL}
NS=envoy-gateway-system
SEL=gateway.envoyproxy.io/owning-gateway-name=envoy-ai-gateway-token-ratelimit,gateway.envoyproxy.io/owning-gateway-namespace=default
OUT="$(cd "$(dirname "$0")" && pwd)/rejected-only-$(date +%s).log"
exec > >(tee "$OUT") 2>&1

# The example's limits are per hour in fixed UTC windows: don't straddle the top of the hour.
MIN=$(date -u +%M)
if [ "$MIN" -ge 55 ]; then echo "UTC minute is $MIN: wait until after the hour, then rerun."; exit 1; fi

DEP=$(kubectl -n $NS get deploy -l "$SEL" -o name)
kubectl -n $NS rollout status "$DEP" --timeout=180s >/dev/null
kubectl -n $NS delete pod -l "$SEL" --wait=true >/dev/null
sleep 3
kubectl -n $NS rollout status "$DEP" --timeout=180s >/dev/null
kubectl -n $NS wait pod -l "$SEL" --for=condition=Ready --timeout=180s >/dev/null
POD=$(kubectl -n $NS get pod -l "$SEL" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
SVC=$(kubectl -n $NS get svc -l "$SEL" -o jsonpath='{.items[0].metadata.name}')
kubectl -n $NS port-forward "svc/$SVC" 18090:80 >/tmp/aigw-pf.log 2>&1 &
PF=$!
trap 'kill $PF 2>/dev/null' EXIT
sleep 3

send() {  # tenant-prefix count
  python3 - "$MODEL" "$1" "$2" <<'PY'
import json, sys, urllib.request, urllib.error
model, prefix, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
for i in range(n):
    body = {"model": model, "messages": [{"role": "user", "content": "Where is the capital of Japan?"}], "max_tokens": 1}
    req = urllib.request.Request("http://localhost:18090/v1/chat/completions", json.dumps(body).encode(),
                                 {"content-type": "application/json", "x-tenant-id": f"{prefix}-{i}",
                                  "x-repro-backend": "vllm-fqdn"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            r.read(); print(r.status, end=" ")
    except urllib.error.HTTPError as e:
        print(e.code, end=" ")
print()
PY
}

T="rej-$(date +%s)"
echo "Envoy pod: $POD (fresh process), UTC $(date -u +%H:%M:%S)"
S1=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf 'step 1, 8 successful requests (each uses 15 input tokens, limit 10): '; send "$T" 8
sleep 3
W1=$(kubectl -n $NS logs "$POD" -c envoy --since-time="$S1" | grep -c 'Invalid hits_addend' || true)
printf 'step 2, same 8 tenants again (expect 429):                       '; send "$T" 8
sleep 3
LOGS=$(kubectl -n $NS logs "$POD" -c envoy --since-time="$S1")
W2=$(grep -c 'Invalid hits_addend' <<<"$LOGS" || true)
echo "Invalid hits_addend lines: after step 1 = $W1, after step 2 = $W2   (8 events -> 4 lines)"
echo "access log for the rejected requests (first 3):"
grep 'ACCESS code=429' <<<"$LOGS" | head -3 || echo "  (none)"
echo "warning lines:"; grep 'Invalid hits_addend' <<<"$LOGS" || echo "  (none)"
