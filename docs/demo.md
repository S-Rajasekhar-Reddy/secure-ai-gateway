# The demo: five scenes, 3 to 4 minutes

A script for a screen recording with captions and no voice. `make demo-k3s` prints each caption and command, waits for Enter, and shows the
real output of the live cluster. It checks every result and stops if one isn't as announced.

## Before recording

1. The gateway, vLLM, `make observability-up` and `make mcp-demo-deploy` are running ([deployment guide](deploy.md)).
2. `DEMO_AUTO=1 make demo-k3s` runs all scenes without waiting. It ends with `ALL SCENES AS ANNOUNCED` and warms up the model.
3. Terminal: about 120 columns, a large font, dark background.
4. For scene 5, sign in to Grafana before you record: `kubectl -n monitoring port-forward svc/kps-grafana 13000:80`, open
   http://localhost:13000, sign in, then stop the port-forward (the script starts its own on the same port).

Enter runs the command on the screen; Enter again goes on. `SCENE=3 make demo-k3s` repeats one scene, to record it again.

The two teams are the tenants `demo` (Team A) and `mcpcheck` (Team B) of `values-local.yaml`. Their keys are public and only work on this cluster.

## Shot list

`chat` and `call_tool` are short names for `curl` commands, defined at the top of [k3s-demo.sh](../scripts/k3s-demo.sh). Ids, times and
counts differ from run to run.

### Scene 1: a secret never reaches the model (about 25 s)

| Caption | Command | Expected |
|---|---|---|
| Someone pastes an AWS key into a question. The gateway refuses it, and names the kind of secret, not the secret. | `chat $TEAM_A '{… "Why does my key AKIAIOSFODNN7EXAMPLE not work?" …}'` | `"message":"Request blocked by content policy: it contains aws_access_key. Remove it and retry."`, `"code":"content_blocked"` |

The key is the example from AWS's documentation.

### Scene 2: personal data is taken out of a live answer (about 45 s)

| Caption | Command | Expected |
|---|---|---|
| The model builds an email address from its parts and streams it. The reader gets a placeholder. | `chat $TEAM_A '{… "stream":true … "The user name is ravi.test and the mail domain is example.org. …"}'` | `"content":"The full email address for Ravi is [EMAIL_1]."` |
| The gateway's log counts what it found, and never says what it was. | `kubectl logs deploy/secure-ai-gateway … \| grep <request id>` | `"output_findings":{"email":1}`, `"output_actions":{"pii":"redact"}` |

The question holds only the two parts, so the address can only come from the model. The words around it can differ.

### Scene 3: the same tool, for two teams (about 40 s)

| Caption | Command | Expected |
|---|---|---|
| Team B's agent calls delete_everything. Its rules don't allow it, so the call never reaches the tool server. | `call_tool $TEAM_B delete_everything` | `"code":-31403,"message":"Tool not permitted"` |
| Team A may use it. (This test tool deletes nothing. It counts its calls.) | `call_tool $TEAM_A delete_everything` | `deleted nothing, call 8` |

### Scene 4: a changed audit log is noticed (about 60 s)

| Caption | Command | Expected |
|---|---|---|
| This is a copy of the audit log. Every line depends on the one before it, and the whole file checks out. | `verify_audit.py $COPY` | `OK … 2774 lines` |
| One line records the refused secret. We change it, as if the request had been allowed. | `sed -n ${LINE}p $COPY …`, then `sed -i ${LINE}'s/"decision":"deny"/"decision":"allow"/' $COPY` | `"decision":"deny"`, `"reason":"content_blocked"`, `"tenant":"demo"`; the second command prints nothing |
| Checked again: the verifier names the line. | `verify_audit.py $COPY` | `FAIL … line 2768 (seq 2767): edited, its content doesn't match its hash` |

Only the copy is changed, in a temporary directory that is deleted at the end. The real log stays as it is.

### Scene 5: one request, one trace (about 50 s)

| Caption | Command | Expected |
|---|---|---|
| One question to the model. The gateway returns the id of its trace. | `chat $TEAM_A '{… "Say hello in one sentence." …}'` | An answer |
| Every step in one trace: the gateway's checks, and the model server's own part. | `demo_trace.py <trace id>` | The list below |
| The same trace in Grafana: | Open the printed link in the browser | The trace view, with `gateway.request` at the top and `llm_request` from vLLM inside `upstream` |

```
gateway.request                 265.2 ms   secure-ai-gateway
  auth                            0.0 ms   secure-ai-gateway
  ratelimit.requests              0.5 ms   secure-ai-gateway
  inspection.input                0.2 ms   secure-ai-gateway
  ratelimit.tokens                0.3 ms   secure-ai-gateway
  upstream                      263.0 ms   secure-ai-gateway
    llm_request                 258.4 ms   vllm
  settle                          0.4 ms   secure-ai-gateway
```

The link works until the last Enter, because the script holds the connection to Grafana. End on the trace view for a few seconds.
