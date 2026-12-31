#!/usr/bin/env bash
# Phase 6 check: the deployed gateway's audit log verifies against the Collector's checkpoints, and a changed
# copy of it doesn't. Copies both to a temporary directory; nothing in the cluster is changed, apart from the
# requests it sends and one short-lived pod that reads the checkpoint volume.
# Needs `make observability-up` and a gateway deployed with config.audit.directory set.
set -euo pipefail
# The interpreter on this machine: make passes PY; run directly, the repo's virtualenv if there is one.
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
OBS_NS=${OBS_NS:-monitoring}
PORT=${PORT:-18083}
MODEL=${MODEL:-Qwen/Qwen3-8B-FP8}
KEY=sk-gw-demo-local-only-do-not-use-in-shared-clusters   # public, from values-local.yaml
BLOCKED=55  # chats with a secret: 2 events each and never counted instead, so at least one checkpoint (every 100) falls among them.
            # They end before the model is called. Together with the 1 allowed they fit the demo tenant's 60 requests a minute.
DENIED=20   # with a bad key: 2 events for the first in a minute, the others are counted
LISTED=20   # model lists: 1 event for the first in a minute, the others are counted

tmp=$(mktemp -d)
pf=
reader=   # the pod that reads the checkpoint volume, once it is created
cleanup() {
  kill $pf 2>/dev/null || true
  [ -z "$reader" ] || kubectl -n "$OBS_NS" delete pod "$reader" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() { echo "FAILED: $*"; exit 1; }

kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >"$tmp/pf.log" 2>&1 & pf=$!
for _ in $(seq 1 20); do curl -sf "localhost:$PORT/healthz" >/dev/null && break; sleep 0.5; done

ask() {  # ask <key> <content>: prints the status code. If the tenant's minute is used up, waits as long as the gateway says
  local code
  for _ in 1 2 3; do
    code=$(ask_once "$@")
    [ "$code" = 429 ] || break
    sleep "$(awk 'tolower($1) == "retry-after:" {print $2 + 0}' "$tmp/headers")"
  done
  echo "$code"
}
ask_once() {
  curl -s -o /dev/null -D "$tmp/headers" -w '%{http_code}' "localhost:$PORT/v1/chat/completions" -H "Authorization: Bearer $1" \
    -H 'Content-Type: application/json' \
    -d "{\"model\":\"$MODEL\",\"max_tokens\":8,\"messages\":[{\"role\":\"user\",\"content\":\"$2\"}]}"
}
[ "$(ask "$KEY" "Say hi")" = 200 ] || fail "a normal request didn't get 200"
for _ in $(seq 1 "$BLOCKED"); do
  [ "$(ask "$KEY" "my key is AKIAIOSFODNN7EXAMPLE")" = 400 ] || fail "a secret (AWS's documentation example) wasn't blocked"
done
for _ in $(seq 1 "$DENIED"); do [ "$(ask sk-gw-not-a-key hi)" = 401 ] || fail "a bad key didn't get 401"; done
for _ in $(seq 1 "$LISTED"); do
  curl -sf -o /dev/null "localhost:$PORT/v1/models" -H "Authorization: Bearer $KEY" || fail "a model list was refused"
done
echo "sent: 1 allowed, $BLOCKED blocked, $DENIED with a bad key, $LISTED model lists"
sleep 3   # checkpoints leave the gateway every second, and the Collector flushes its file every second

pod=$(kubectl -n "$NAMESPACE" get pods -l "app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=gateway" \
      --field-selector=status.phase=Running --sort-by=.metadata.creationTimestamp -o name | tail -1)
dir=$(kubectl -n "$NAMESPACE" exec "$pod" -- python -c \
      'from gateway.config import load_config; print(load_config().audit.directory or "")')
[ -n "$dir" ] || fail "the deployed gateway has no config.audit.directory"
mkdir "$tmp/audit"
kubectl -n "$NAMESPACE" exec "$pod" -- tar cf - -C "$dir" . | tar xf - -C "$tmp/audit"

# The Collector's image has no shell, so a short-lived pod reads its volume. The pod sleeps and the file is
# read with `exec`: attaching to a pod that only runs `cat` fails when `cat` is done before the attach.
# (`kubectl logs` would work too, until the file is larger than the node's log rotation limit.)
img=$(kubectl -n "$NAMESPACE" get "$pod" -o jsonpath='{.spec.containers[0].image}')
reader=audit-checkpoint-reader-$$
kubectl -n "$OBS_NS" run "$reader" --quiet --restart=Never --image="$img" \
  --image-pull-policy=Never --overrides='{"spec":{"automountServiceAccountToken":false,
    "activeDeadlineSeconds":120,"terminationGracePeriodSeconds":0,
    "containers":[{"name":"r","image":"'"$img"'","imagePullPolicy":"Never",
      "command":["sleep","120"],
      "volumeMounts":[{"name":"c","mountPath":"/c","readOnly":true}]}],
    "volumes":[{"name":"c","persistentVolumeClaim":{"claimName":"audit-checkpoints","readOnly":true}}]}}' >/dev/null
kubectl -n "$OBS_NS" wait --for=condition=Ready "pod/$reader" --timeout=60s >/dev/null || fail "the reader pod didn't start"
kubectl -n "$OBS_NS" exec "$reader" -- cat /c/audit-checkpoints.jsonl > "$tmp/checkpoints.jsonl"
[ -s "$tmp/checkpoints.jsonl" ] || fail "no checkpoints on the Collector's volume"

echo; echo "== untouched"
"$PY" scripts/verify_audit.py "$tmp/audit" --checkpoints "$tmp/checkpoints.jsonl" || fail "the untouched log didn't verify"
newest=$(ls -t "$tmp"/audit/audit-*.jsonl | head -1)
grep -q '"event":"auth.denied"' "$newest" || fail "no auth.denied event in the newest file"
grep -q '"event":"inspection.input"' "$newest" || fail "no inspection.input event in the newest file"
lists=$(tail -20 "$newest" | grep '"event":"request.completed"' | grep -c '"path":"/v1/models"' || true)  # they were sent last
[ "$lists" -ge 1 ] && [ "$lists" -le 3 ] || fail "$lists of the last 20 events are model lists; 1 or 2 were expected"
! grep -q AKIAIOSFODNN7EXAMPLE "$newest" || fail "the blocked value is in the audit log"

tampered() {  # tampered <name> <sed script>: the verifier must fail on a changed copy and name a line
  rm -rf "$tmp/t"; cp -r "$tmp/audit" "$tmp/t"
  sed -i "$2" "$tmp/t/$(basename "$newest")"
  echo; echo "== $1"
  if "$PY" scripts/verify_audit.py "$tmp/t" --checkpoints "$tmp/checkpoints.jsonl" > "$tmp/out"; then
    cat "$tmp/out"; fail "$1 was not noticed"
  fi
  grep FAIL "$tmp/out"
  grep -q "line [0-9]" "$tmp/out" || fail "$1: no line named"
}
tampered "line 10 edited" '10s/"instance":"/&x/'
tampered "line 10 deleted" '10d'
tampered "lines 10 and 11 swapped" '10{h;d};11{G}'
tampered "everything after line 10 cut off" '11,$d'
echo; echo "ALL PASSED"
