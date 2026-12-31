"""The live trace check must fail on traces that don't prove the point."""
import base64
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "trace_check", Path(__file__).parent.parent / "scripts" / "trace_check.py")
trace_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace_check)

TRACE, OTHER, CALLER = "aa" * 16, "bb" * 16, ("cc" * 16, "dd" * 8)
RID = "0123456789abcdef0123456789abcdef"
ROOT, UP, LLM = "01" * 8, "02" * 8, "03" * 8


def b64(hex_id):
    return base64.b64encode(bytes.fromhex(hex_id)).decode()


def span(name, sid, parent="", start=0, end=100, trace=TRACE, attributes=None, links=()):
    s = {"traceId": b64(trace), "spanId": b64(sid), "name": name,
         "startTimeUnixNano": str(start * 10**6), "endTimeUnixNano": str(end * 10**6),
         "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in (attributes or {}).items()],
         "links": [{"traceId": b64(t), "spanId": b64(i)} for t, i in links]}
    return s | ({"parentSpanId": b64(parent)} if parent else {})


def tempo_doc(root=None, llm=None, upstream=True, llm_spans=1):
    """A good trace in the shape Tempo returns, with overrides for the root and vLLM's span."""
    gateway = [span("gateway.request", ROOT, **{"links": [CALLER], **(root or {})})]
    gateway += [span(n, f"1{i}" * 8, ROOT) for i, n in enumerate(sorted(trace_check.GATEWAY_SPANS - {"upstream"}))]
    if upstream:
        gateway.append(span("upstream", UP, ROOT, start=10, end=90))
    vllm = [span("llm_request", LLM, **{"parent": UP, "start": 12, "end": 88,
                                        "attributes": {"gen_ai.request.id": f"chatcmpl-{RID}"}, **(llm or {})})]

    def resource(service, spans):
        return {"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
                "scopeSpans": [{"spans": spans}]}
    return {"trace": {"resourceSpans": [resource("secure-ai-gateway", gateway), resource("vllm", vllm * llm_spans)]}}


def failed(doc):
    results = trace_check.check_trace(trace_check.spans_of(doc), trace_id=TRACE, request_id=RID, caller=CALLER)
    return [what for what, ok, _ in results if not ok]


def test_good_trace_passes():
    doc = tempo_doc()
    assert failed(doc) == [] and trace_check.complete(trace_check.spans_of(doc))


@pytest.mark.parametrize("doc,expected", [
    (tempo_doc(llm={"parent": ROOT}), "llm_request's parent is the upstream span"),
    (tempo_doc(llm={"parent": ""}), "llm_request's parent is the upstream span"),
    (tempo_doc(llm={"trace": OTHER}), "one trace, the one named by x-trace-id"),
    (tempo_doc(llm_spans=0), "one vLLM llm_request"),
    (tempo_doc(llm_spans=2), "one vLLM llm_request"),
    (tempo_doc(upstream=False), "every gateway step is a child of gateway.request"),
    (tempo_doc(llm={"attributes": {"gen_ai.request.id": "chatcmpl-someone-else"}}),
     "vLLM's own request id contains the gateway's"),
    (tempo_doc(llm={"start": 1}), "llm_request runs inside upstream"),
    (tempo_doc(llm={"end": 99}), "llm_request runs inside upstream"),
    (tempo_doc(root={"parent": CALLER[1]}), "one gateway.request, with no parent"),
    (tempo_doc(root={"links": []}), "the caller's traceparent is only a link"),
    ({}, "one gateway.request, with no parent"),
])
def test_bad_traces_fail(doc, expected):
    assert expected in failed(doc)


def test_keeps_waiting_until_vllm_has_reported():
    assert not trace_check.complete(trace_check.spans_of(tempo_doc(llm_spans=0)))
    assert not trace_check.complete(trace_check.spans_of({"status": "COMPLETE"}))


def test_the_demo_s_list_and_link(monkeypatch):
    monkeypatch.syspath_prepend(Path(__file__).parent.parent / "scripts")
    from demo_trace import link, tree
    spans = [{"id": i, "parent": p, "name": n, "service": "s", "start": s, "end": e} for i, p, n, s, e in (
        ("c", "b", "llm_request", 3, 2_000_003), ("a", "caller", "gateway.request", 0, 5_000_000),
        ("b", "a", "upstream", 2, 4_000_002), ("d", "a", "auth", 1, 1))]
    lines = tree(spans)
    assert [line[:28].rstrip() for line in lines] == ["gateway.request", "  auth", "  upstream", "    llm_request"]
    assert "4.0 ms" in lines[2]
    url = link("ab" * 16, "http://localhost:13000")
    assert url.startswith("http://localhost:13000/explore?") and "ab" * 16 in url and " " not in url
