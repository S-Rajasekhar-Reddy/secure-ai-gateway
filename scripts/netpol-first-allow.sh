#!/usr/bin/env bash
# How long after a new pod starts does a NetworkPolicy allow rule let it through?
# Starts N short-lived pods that the upstream lockdown policy ALLOWS (label job-name=vllm-bench-serve)
# and times, from the moment the container's Python starts, until its first successful request to vLLM.
#   RUNS=10 scripts/netpol-first-allow.sh
set -euo pipefail
# The interpreter on this machine: make passes PY; run directly, the repo's virtualenv if there is one.
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
NS=${NAMESPACE:-default}
RELEASE=${RELEASE:-secure-ai-gateway}
URL=${VLLM_URL:-http://vllm:8000/v1/models}
RUNS=${RUNS:-10}
img=$(kubectl -n "$NS" get deploy "$RELEASE" -o jsonpath='{.spec.template.spec.containers[0].image}')

echo "k3s: $(kubectl version -o json | "$PY" -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
echo "node: $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kernelVersion}'), pods on node: $(kubectl get pods -A --no-headers | wc -l)"
echo "policy: $(kubectl -n "$NS" get networkpolicy "$RELEASE-upstream-lockdown" -o name)"
echo

results=()
for i in $(seq 1 "$RUNS"); do
  r=$(kubectl -n "$NS" run "netpol-timing-$i" --rm -i --quiet --restart=Never --image="$img" \
      --image-pull-policy=Never --labels="job-name=vllm-bench-serve" --command -- python -c "
import time, urllib.request
t0, tries = time.monotonic(), 0
while time.monotonic() - t0 < 30:
    tries += 1
    try:
        urllib.request.urlopen('$URL', timeout=1)
        print(f'{time.monotonic() - t0:.2f} {tries}')
        break
    except Exception:
        time.sleep(0.1)
else:
    print('timeout 30')
" 2>/dev/null | tail -1)
  echo "run $i: first allowed after ${r% *} s (attempts: ${r#* })"
  results+=("${r% *}")
  sleep 2
done

printf '%s\n' "${results[@]}" | "$PY" -c "
import statistics, sys
v = [float(x) for x in sys.stdin.read().split() if x != 'timeout']
if v:
    print(f'\nn={len(v)}  min {min(v):.2f} s  median {statistics.median(v):.2f} s  max {max(v):.2f} s')
"
