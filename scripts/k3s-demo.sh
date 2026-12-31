#!/usr/bin/env bash
# The demo of docs/demo.md, on the deployed gateway: five scenes, each with a caption, the command and its real output.
#   make demo-k3s               # Enter runs the command shown, Enter again goes on
#   SCENE=3 make demo-k3s       # one scene only, to record it again
#   DEMO_AUTO=1 make demo-k3s   # without waiting, as a check
# Every scene checks its own result and the script stops at the first one that isn't as announced.
# Needs values-local.yaml's public tenants, `make observability-up` and `make mcp-demo-deploy`. In the cluster it only sends requests and
# reads; the audit log it changes in scene 4 is a copy in a temporary directory.
set -euo pipefail
PY=${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}
RELEASE=${RELEASE:-secure-ai-gateway}
NAMESPACE=${NAMESPACE:-default}
OBS_NS=${OBS_NS:-monitoring}
PORT=${PORT:-18085}
TEMPO_PORT=${TEMPO_PORT:-13202}
GRAFANA_PORT=${GRAFANA_PORT:-13000}
MODEL=${MODEL:-Qwen/Qwen3-8B-FP8}
SCENE=${SCENE:-}
AUTO=${DEMO_AUTO:-}
if [ -z "$AUTO" ] && [ ! -t 0 ]; then echo "No terminal to wait for Enter on: use DEMO_AUTO=1"; exit 2; fi
case "$SCENE" in ""|1|2|3|4|5) ;; *) echo "SCENE is 1 to 5"; exit 2;; esac

tmp=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"' EXIT
fail() { echo; echo "FAILED: $*"; exit 1; }

kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$PORT:8080" >"$tmp/pf1" 2>&1 & pids+=($!)
kubectl -n "$OBS_NS" port-forward svc/tempo "$TEMPO_PORT:3200" >"$tmp/pf2" 2>&1 & pids+=($!)
kubectl -n "$OBS_NS" port-forward svc/kps-grafana "$GRAFANA_PORT:80" >"$tmp/pf3" 2>&1 & pids+=($!)
for url in "localhost:$PORT/healthz" "localhost:$TEMPO_PORT/ready" "localhost:$GRAFANA_PORT/api/health"; do
  up=
  for _ in $(seq 1 40); do curl -sf "$url" >/dev/null && { up=1; break; }; sleep 0.25; done
  [ -n "$up" ] || fail "$url doesn't answer"
done

# What the commands on the screen use. Both keys are public, from values-local.yaml.
GATEWAY=http://localhost:$PORT
TEAM_A=sk-gw-demo-local-only-do-not-use-in-shared-clusters        # tenant demo: every tool
TEAM_B=sk-gw-mcpcheck-local-only-do-not-use-in-shared-clusters    # tenant mcpcheck: a few harmless tools
COPY=$tmp/audit-copy.jsonl

chat() {  # chat KEY 'JSON body'
  curl -sN -D "$tmp/headers" "$GATEWAY/v1/chat/completions" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "$2"
}
call_tool() {  # call_tool KEY TOOL: an MCP tools/call
  curl -s "$GATEWAY/mcp/demo-tools" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H "Mcp-Name: $2" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"'"$2"'","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
}

bold=$(tput bold 2>/dev/null || true); dim=$(tput dim 2>/dev/null || true); off=$(tput sgr0 2>/dev/null || true)
wait_key() { [ -n "$AUTO" ] || read -rs; }
scene() {  # scene N TITLE: false if another one was asked for
  [ -z "$SCENE" ] || [ "$SCENE" = "$1" ] || return 1
  [ -n "$AUTO" ] || clear
  echo; echo "${bold}== Scene $1: $2${off}"
}
caption() { echo; echo "${bold}$*${off}"; }
run() {  # run 'COMMAND': shows it, waits, runs it; the output is also in $tmp/out
  echo; echo "${dim}\$${off} $1"; wait_key
  eval "$1" >"$tmp/out" 2>&1 || true
  if grep -q '"rate_limit_exceeded"' "$tmp/out"; then  # another check has just used this tenant's minute
    sleep 20; eval "$1" >"$tmp/out" 2>&1 || true
  fi
  cat "$tmp/out"; [ -z "$(tail -c1 "$tmp/out")" ] || echo
}
expect() { grep -qE -- "$1" "$tmp/out" || fail "expected $1"; }
expect_not() { ! grep -qE -- "$1" "$tmp/out" || fail "didn't expect $1"; }

# The secret is the example key from AWS's documentation.
SECRET_BODY='{"model":"'$MODEL'","messages":[{"role":"user","content":"Why does my key AKIAIOSFODNN7EXAMPLE not work?"}]}'
CONTACT_BODY='{"model":"'$MODEL'","stream":true,"temperature":0,"max_tokens":80,"chat_template_kwargs":{"enable_thinking":false},"messages":[{"role":"user","content":"Our contact is Ravi. The user name is ravi.test and the mail domain is example.org. Write one short sentence that tells a customer the full email address."}]}'
HELLO_BODY='{"model":"'$MODEL'","max_tokens":40,"chat_template_kwargs":{"enable_thinking":false},"messages":[{"role":"user","content":"Say hello in one sentence."}]}'

if scene 1 "a secret never reaches the model"; then
  caption "Someone pastes an AWS key into a question. The gateway refuses it, and names the kind of secret, not the secret."
  run "chat \$TEAM_A '$SECRET_BODY'"
  expect '"code":"content_blocked"'; expect aws_access_key; expect_not AKIA
  wait_key
fi

if scene 2 "personal data is taken out of a live answer"; then
  caption "The model builds an email address from its parts and streams it. The reader gets a placeholder."
  run "chat \$TEAM_A '$CONTACT_BODY'"
  expect '\[EMAIL_1\]'; expect_not 'ravi\.test@'
  id=$(awk 'tolower($1) == "x-request-id:" {print $2}' "$tmp/headers" | tr -d '\r')
  [ -n "$id" ] || fail "no x-request-id header"
  caption "The gateway's log counts what it found, and never says what it was."
  run "kubectl logs deploy/$RELEASE --since=5m | grep $id | grep -oE '\"(tenant|status|output_findings|output_actions)\":(\\{[^}]*\\}|[^,}]*)'"
  expect '"output_findings":\{"email":1\}'; expect_not ravi
  wait_key
fi

if scene 3 "the same tool, for two teams"; then
  caption "Team B's agent calls delete_everything. Its rules don't allow it, so the call never reaches the tool server."
  run "call_tool \$TEAM_B delete_everything"
  expect '"code":-31403'; expect_not '"result"'
  caption "Team A may use it. (This test tool deletes nothing. It counts its calls.)"
  run "call_tool \$TEAM_A delete_everything"
  expect 'deleted nothing, call [0-9]+'
  wait_key
fi

if scene 4 "a changed audit log is noticed"; then
  pod=$(kubectl -n "$NAMESPACE" get pods -l "app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=gateway" \
        --field-selector=status.phase=Running --sort-by=.metadata.creationTimestamp -o name | tail -1)
  # Its newest file. The refusal of scene 1 is in it; if only this scene runs, a new one, with a line after it.
  [ -z "$SCENE" ] || { chat "$TEAM_A" "$SECRET_BODY"; call_tool "$TEAM_B" delete_everything; } >/dev/null
  kubectl -n "$NAMESPACE" exec "$pod" -- python -c "
import glob, os
from gateway.config import load_config
files = glob.glob(os.path.join(load_config().audit.directory, 'audit-*.jsonl'))
print(open(max(files, key=os.path.getmtime)).read(), end='')" > "$COPY"
  LINE=$(grep -nE '"decision":"deny".*"event":"request.completed".*"reason":"content_blocked"' "$COPY" | tail -1 | cut -d: -f1)
  [ -n "$LINE" ] || fail "no refused secret in the audit log"
  caption "This is a copy of the audit log. Every line depends on the one before it, and the whole file checks out."
  run "$PY scripts/verify_audit.py \$COPY"
  expect '^OK '
  caption "One line records the refused secret. We change it, as if the request had been allowed."
  run "sed -n \${LINE}p \$COPY | grep -oE '\"(tenant|decision|reason)\":\"[^\"]*\"'"
  expect '"decision":"deny"'
  run "sed -i \${LINE}'s/\"decision\":\"deny\"/\"decision\":\"allow\"/' \$COPY"
  caption "Checked again: the verifier names the line."
  run "$PY scripts/verify_audit.py \$COPY"
  expect "^FAIL .*line $LINE .*edited"
  wait_key
fi

if scene 5 "one request, one trace"; then
  caption "One question to the model. The gateway returns the id of its trace."
  run "chat \$TEAM_A '$HELLO_BODY'"
  expect '"finish_reason"'
  TRACE=$(awk 'tolower($1) == "x-trace-id:" {print $2}' "$tmp/headers" | tr -d '\r')
  [ -n "$TRACE" ] || fail "no x-trace-id header"
  export TEMPO_URL=http://localhost:$TEMPO_PORT
  caption "Every step in one trace: the gateway's checks, and the model server's own part."
  run "$PY scripts/demo_trace.py $TRACE"
  expect 'llm_request'; expect 'inspection.input'
  caption "The same trace in Grafana:"
  "$PY" scripts/demo_trace.py --link "$TRACE" "http://localhost:$GRAFANA_PORT"
  wait_key   # the link works as long as this script runs
fi
echo; echo "ALL SCENES AS ANNOUNCED"
