#!/usr/bin/env bash
# Phase 6 check: MCP tool rules on the deployed gateway, in front of the test server from `make mcp-demo-deploy`.
#   1. Only the gateway can reach the test server.
#   2. The official SDK's client, as two tenants: filtered tools/list, delete_everything denied for one and allowed
#      for the other (scripts/live_check_mcp.py).
#   3. The audit events and Tempo traces of those calls (scripts/mcp_check.py).
# Uses the public tenants `demo` (all tools) and `mcpcheck` from values-local.yaml. Needs `make observability-up` too.
set -euo pipefail
# The interpreter on this machine: make passes PY; run directly, the repo's virtualenv if there is one.
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
OBS_NS=${OBS_NS:-monitoring}
PORT=${PORT:-18084}
TEMPO_PORT=${TEMPO_PORT:-13201}
HOST=mcp-demo.$NAMESPACE.svc.cluster.local

tmp=$(mktemp -d /tmp/sag-mcp-check.XXXXXX)   # keeps the last run's requests and audit log for a look afterwards
echo "working files: $tmp"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
fail() { echo "FAILED: $*"; exit 1; }

pod=$(kubectl -n "$NAMESPACE" get pods -l "app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=gateway" \
      --field-selector=status.phase=Running --sort-by=.metadata.creationTimestamp -o name | tail -1)
[ -n "$pod" ] || fail "no running gateway pod"
img=$(kubectl -n "$NAMESPACE" get "$pod" -o jsonpath='{.spec.containers[0].image}')
echo "gateway image $img, test server image $(kubectl -n "$NAMESPACE" get deploy mcp-demo \
      -o jsonpath='{.spec.template.spec.containers[0].image}')"

# Prints "connected", or "blocked" if no connection succeeds for 20 s. k3s's policy controller admits a new pod's IP
# only after it has seen the pod, so a first refusal proves nothing. A name that doesn't resolve is an error.
probe="
import socket, time
address = socket.gethostbyname('$HOST')
result, deadline = 'blocked', time.time() + 20
while time.time() < deadline:
    try:
        socket.create_connection((address, 8000), timeout=3).close()
        result = 'connected'
        break
    except OSError:
        time.sleep(1)
print(result)
"
got=$(kubectl -n "$NAMESPACE" exec "$pod" -- python -c "$probe" | tail -1)
[ "$got" = connected ] || fail "the gateway can't reach the test server: ${got:-no answer}"
echo "[PASS] gateway pod -> test server: $got"
got=$(kubectl -n "$NAMESPACE" run "mcp-check-other-$$" --rm -i --quiet --restart=Never --image="$img" \
      --image-pull-policy=Never --labels=app=mcp-check --command -- python -c "$probe" 2>/dev/null | tail -1)
[ "$got" = blocked ] || fail "another pod -> test server: ${got:-no answer}, want blocked"
echo "[PASS] another pod -> test server: $got"

kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >"$tmp/pf-gateway.log" 2>&1 & pids+=($!)
kubectl -n "$OBS_NS" port-forward svc/tempo "$TEMPO_PORT:3200" >"$tmp/pf-tempo.log" 2>&1 & pids+=($!)
for url in "localhost:$PORT/healthz" "localhost:$TEMPO_PORT/ready"; do
  for _ in $(seq 1 20); do curl -sf "$url" >/dev/null && break; sleep 0.5; done
done

echo; echo "== SDK client"
GATEWAY_URL="http://localhost:$PORT/mcp" REQUESTS_FILE="$tmp/requests.jsonl" \
GATEWAY_KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters \
GATEWAY_KEY_LIMITED=sk-gw-mcpcheck-local-only-do-not-use-in-shared-clusters \
  "$PY" scripts/live_check_mcp.py

echo; echo "== audit log and traces"
kubectl -n "$NAMESPACE" exec "$pod" -- python -c "
import glob, os
from gateway.config import load_config
files = glob.glob(os.path.join(load_config().audit.directory, 'audit-*.jsonl'))
print(open(max(files, key=os.path.getmtime)).read(), end='')" > "$tmp/audit.jsonl"
TEMPO_URL="http://localhost:$TEMPO_PORT" "$PY" scripts/mcp_check.py "$tmp/requests.jsonl" "$tmp/audit.jsonl"
