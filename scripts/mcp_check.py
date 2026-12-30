"""Second half of `make mcp-check-k3s` (phase 6): what the MCP calls of scripts/live_check_mcp.py left behind.

    TEMPO_URL=http://localhost:13200 python scripts/mcp_check.py REQUESTS AUDIT_LOG

REQUESTS is what live_check_mcp.py wrote to its REQUESTS_FILE: one line per request, with the ids from the gateway's
response headers. AUDIT_LOG is the running gateway's audit file. For the same tool, delete_everything, denied for one
tenant and allowed for the other, the audit log must have the decision, and Tempo one trace per call. The denied
call's trace must have no `upstream` span: it was never forwarded.

check_audit and check_trace do the judging and have their own tests (tests/test_mcp_sdk.py).
"""
import json
import os
import sys
import time

from trace_check import FIND_TIMEOUT_S, spans_of

TOOL = "delete_everything"
# The two tenants of values-local.yaml, in the roles live_check_mcp.py calls full and limited.
TENANTS = {"full": os.environ.get("TENANT_FULL", "demo"), "limited": os.environ.get("TENANT_LIMITED", "mcpcheck")}
GATEWAY_STEPS = {"auth", "ratelimit.requests", "mcp.check"}


def first(requests: list[dict], who: str, method: str, name: str | None = None) -> dict:
    return next(r for r in requests if (r["who"], r["method"], r["name"]) == (who, method, name))


def check_audit(requests: list[dict], log: str, tenants: dict = TENANTS) -> list[tuple]:
    """[(what, passed, detail)]"""
    events = [json.loads(line) for line in log.splitlines()]
    results = []

    def expect(what: str, request: dict, event: str, not_event: str | None = None, **fields) -> None:
        mine = [e for e in events if e.get("request_id") == request["request_id"]]
        found = [e for e in mine if e["event"] == event]
        fields = {"tenant": tenants[request["who"]], "server": request["server"], "trace_id": request["trace_id"],
                  **fields}
        ok = (len(found) == 1 and all(found[0].get(k) == v for k, v in fields.items())
              and not any(e["event"] == not_event for e in mine) and mine[-1]["event"] == "request.completed")
        shown = {k: found[0].get(k) for k in fields} if found else [e["event"] for e in mine]
        results.append((what, ok, f"{event} {json.dumps(shown)}"))

    expect("audit: the denied call, with tool and rule", first(requests, "limited", "tools/call", TOOL), "mcp.denied",
           "mcp.tool.allowed", decision="deny", reason="tool_denied", tool=TOOL, tool_rule="deny:delete_*")
    expect("audit: the same tool allowed for the other tenant", first(requests, "full", "tools/call", TOOL),
           "mcp.tool.allowed", "mcp.denied", decision="allow", tool=TOOL, tool_rule="allow:*")
    expect("audit: the filtered list, hidden tools counted", first(requests, "limited", "tools/list"),
           "mcp.tools.listed", tools_shown=6, tools_hidden=2)
    expect("audit: a tool no rule names is a hash", first(requests, "limited", "tools/call", "no_such_tool"),
           "mcp.denied", tool=None, tool_ref="unlisted", tool_length=len("no_such_tool"), tool_rule="default")
    results.append(("audit: that name is nowhere in the log", "no_such_tool" not in log, f"searched {len(log)} characters"))
    return results


def check_trace(spans: list[dict], *, trace_id: str, forwarded: bool) -> list[tuple]:
    """[(what, passed, detail)] for one call's trace."""
    roots = [s for s in spans if s["name"] == "gateway.request"]
    ids = {s["trace"] for s in spans}
    results = [("one trace, the one named by x-trace-id", ids == {trace_id}, f"trace ids: {sorted(ids)}")]
    ok = len(roots) == 1 and roots[0]["parent"] == ""
    results.append(("one gateway.request, with no parent", ok, f"found {len(roots)}"))
    if not ok:
        return results
    [root] = roots
    children = sorted(s["name"] for s in spans if s["parent"] == root["id"])
    want = sorted(GATEWAY_STEPS | ({"upstream"} if forwarded else set()))
    results.append((f"its steps {'include' if forwarded else 'have no'} upstream", children == want, ", ".join(children)))
    got = [root["attributes"].get(k) for k in ("mcp.method.name", "gateway.outcome")]
    results.append(("method and outcome are on it", got == ["tools/call", "relayed" if forwarded else "refused"], str(got)))
    return results


def main(requests_file: str, audit_file: str) -> int:
    import httpx
    with open(requests_file) as f:
        requests = [json.loads(line) for line in f]
    with open(audit_file) as f:
        log = f.read()
    results = check_audit(requests, log)
    tempo = httpx.Client(base_url=os.environ["TEMPO_URL"], timeout=30, trust_env=False)
    for who, label, forwarded in (("limited", "denied", False), ("full", "allowed", True)):
        trace_id = first(requests, who, "tools/call", TOOL)["trace_id"]
        raw, spans, t0 = "", [], time.monotonic()
        while time.monotonic() - t0 < FIND_TIMEOUT_S:
            found = tempo.get(f"/api/v2/traces/{trace_id}")
            if found.status_code == 200:
                raw = found.text
                spans = spans_of(json.loads(raw))
                if any(s["name"] == "gateway.request" for s in spans):  # it ends last
                    break
            time.sleep(1)
        print(f"\n{label} call to {TOOL}: trace {trace_id}")
        for s in sorted(spans, key=lambda s: s["start"]):
            print(f"  {s['service']:<18} {s['name']:<19} id {s['id']} parent {s['parent'] or '-':<16} "
                  f"{(s['end'] - s['start']) / 1e6:8.1f} ms")
        results += [(f"trace of the {label} call: {what}", *rest)
                    for what, *rest in check_trace(spans, trace_id=trace_id, forwarded=forwarded)]
        results.append((f"trace of the {label} call: no tool name in it", bool(raw) and TOOL not in raw,
                        f"searched {len(raw)} characters"))
    print()
    for what, passed, detail in results:
        print(f"[{'PASS' if passed else 'FAIL'}] {what}: {detail}")
    failures = sum(not passed for _, passed, _ in results)
    print(f"\n{'ALL PASSED' if not failures else f'{failures} FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
