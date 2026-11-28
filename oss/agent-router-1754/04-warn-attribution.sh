#!/usr/bin/env bash
# Which requests cause Envoy's "Invalid hits_addend" warning? (agent-router #1786 evidence)
# Envoy logs it with ENVOY_LOG_EVERY_POW_2 (on the 1st, 2nd, 4th, 8th... occurrence per process), so
# each phase starts a fresh Envoy process: n events -> floor(log2 n)+1 lines (8 events -> 4 lines).
#   MODEL=Qwen/Qwen3-8B-FP8 ./04-warn-attribution.sh
set -euo pipefail
MODEL=${MODEL:?set MODEL}
NS=envoy-gateway-system
SEL=gateway.envoyproxy.io/owning-gateway-name=envoy-ai-gateway-token-ratelimit,gateway.envoyproxy.io/owning-gateway-namespace=default
RUN=$(date +%s)
OUT="$(cd "$(dirname "$0")" && pwd)/warn-attribution-$RUN.log"
exec > >(tee "$OUT") 2>&1

echo "== Access log with each request's cost metadata (this rolls a new Envoy pod)"
kubectl -n default patch envoyproxy envoy-ai-gateway-token-ratelimit --type merge -p '{"spec":{"telemetry":{"accessLog":{"settings":[{"format":{"type":"Text","text":"ACCESS code=%RESPONSE_CODE% flags=%RESPONSE_FLAGS% tenant=%REQ(x-tenant-id)% md=%DYNAMIC_METADATA(io.envoy.ai_gateway)%\n"},"sinks":[{"type":"File","file":{"path":"/dev/stdout"}}]}]}}}}'

rollout_done() {
  local dep; dep=$(kubectl -n $NS get deploy -l "$SEL" -o name)
  kubectl -n $NS rollout status "$dep" --timeout=180s >/dev/null
}

fresh_envoy() {
  rollout_done   # never delete pods while a rollout is still replacing them
  local old
  old=$(kubectl -n $NS get pod -l "$SEL" -o jsonpath='{.items[*].metadata.name}')
  [ -n "$old" ] && kubectl -n $NS delete pod $old --wait=true >/dev/null
  sleep 3
  rollout_done
  kubectl -n $NS wait pod -l "$SEL" --for=condition=Ready --timeout=180s >/dev/null
  POD=$(kubectl -n $NS get pod -l "$SEL" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
  SVC=$(kubectl -n $NS get svc -l "$SEL" -o jsonpath='{.items[0].metadata.name}')
  kubectl -n $NS port-forward "svc/$SVC" 18090:80 >/tmp/aigw-pf.log 2>&1 &
  PF=$!
  sleep 3
}

send() {  # mode(stream|plain) tenant-prefix count  -> prints one status per request
  python3 - "$MODEL" "$1" "$2" "$3" <<'PY'
import json, sys, urllib.request, urllib.error
model, mode, prefix, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
for i in range(n):
    body = {"model": model, "messages": [{"role": "user", "content": "Where is the capital of Japan?"}], "max_tokens": 1}
    if mode == "stream":
        body["stream"] = True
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

phase() {  # name mode tenant-prefix
  echo; echo "== Phase $1: $2 requests, tenants $3-0..7 (fresh Envoy process)"
  fresh_envoy
  local start; start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf 'statuses: '; send "$2" "$3" 8
  sleep 3
  local logs; logs=$(kubectl -n $NS logs "$POD" -c envoy --since-time="$start")
  echo "Invalid hits_addend lines: $(grep -c 'Invalid hits_addend' <<<"$logs" || true)  (0 -> 0 events, 4 -> 8 events)"
  echo "access log (first 2):"; grep '^ACCESS\|"ACCESS' <<<"$logs" | head -2 || echo "  (no access log lines found)"
  kill $PF 2>/dev/null || true
}

phase A plain  "warnA-$RUN"     # 8 successful requests (each uses 15 input tokens > 10: tenants now exhausted)
phase B stream "warnB-$RUN"     # 8 successful streamed requests
phase C plain  "warnA-$RUN"     # same tenants as A: all 8 should be rejected with 429
echo; echo "log saved: $OUT"
