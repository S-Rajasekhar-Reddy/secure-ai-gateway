#!/usr/bin/env bash
# Who can reach vLLM directly? Runs short-lived pods (from the gateway image, already in k3s) that call
# vLLM's /v1/models, with and without an allowed label. Each pod retries for 20 s: k3s's policy
# controller (kube-router) admits a new pod's IP only after it has seen the pod, so a pod's first
# request can be refused even when it is allowed. Allowed = any 200 in the window; blocked = none.
#   scripts/lockdown-test.sh on    # expect: unlabelled pod blocked, P1 bench-labelled pod allowed
#   scripts/lockdown-test.sh off   # expect: both allowed (today's state: the gateway can be skipped)
set -euo pipefail
MODE=${1:?usage: lockdown-test.sh on|off}
NS=${NAMESPACE:-default}
RELEASE=${RELEASE:-secure-ai-gateway}
URL=${VLLM_URL:-http://vllm:8000/v1/models}
img=$(kubectl -n "$NS" get deploy "$RELEASE" -o jsonpath='{.spec.template.spec.containers[0].image}')
fails=0

call() {  # pod name, labels -> prints "200" or "blocked"
  kubectl -n "$NS" run "$1" --rm -i --quiet --restart=Never --image="$img" --image-pull-policy=Never \
    --labels="$2" --command -- python -c "
import time, urllib.request
result, deadline = 'blocked', time.time() + 20
while time.time() < deadline:
    try:
        result = str(urllib.request.urlopen('$URL', timeout=3).status)
        break
    except Exception:
        time.sleep(1)
print(result)
" 2>/dev/null | tail -1
}

check() {  # name, got, want
  if [ "$2" = "$3" ]; then echo "[PASS] $1: $2"; else echo "[FAIL] $1: got $2, want $3"; fails=$((fails+1)); fi
}

other=$(call lockdown-test-other "app=lockdown-test")
bench=$(call lockdown-test-bench "job-name=vllm-bench-serve")
if [ "$MODE" = on ]; then
  check "unlabelled pod -> vLLM" "$other" blocked
else
  check "unlabelled pod -> vLLM" "$other" 200
fi
check "P1 bench-labelled pod -> vLLM" "$bench" 200

if [ "$fails" -gt 0 ] && [ "$MODE" = on ]; then
  echo "allow list in the rendered policy:"
  kubectl -n "$NS" get networkpolicy "$RELEASE-upstream-lockdown" -o jsonpath='{.spec.ingress[0].from}'; echo
fi
echo
kubectl -n "$NS" get pods -l app.kubernetes.io/instance=vllm \
  -o custom-columns=POD:.metadata.name,STATUS:.status.phase,READY:.status.containerStatuses[0].ready,RESTARTS:.status.containerStatuses[0].restartCount
exit $fails
