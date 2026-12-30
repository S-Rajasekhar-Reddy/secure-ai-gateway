"""What the gateway records of a caller's X-Request-ID: a UUID or a ULID as it is, anything else as a hash and a length."""
import hashlib
import json
import logging
import time

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.requests import Request

from gateway.handlers import _LOGGABLE_REQUEST_ID, _request_ids

from .conftest import KEY_A
from .test_mcp import FakeBoth, call, events, hdrs, mcp_cfg

CHAT = "/v1/chat/completions"
UUID4 = "3f2b8c1e-9d4a-4e6f-8b7a-1c2d3e4f5a6b"
ULID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
RAW, HASH, LENGTH = "client_request_id", "caller_request_id_sha256", "caller_request_id_length"


@pytest.fixture
def upstream():
    return FakeBoth()


@pytest.fixture
def recorded(make_client, tmp_path, caplog):
    """recorded(id) -> what each record of four requests with that id says about it: chat, a refused chat request,
    the model list and MCP; in the access log, the audit log and (all but the model list) the span."""
    caplog.set_level(logging.INFO, logger="gateway.access")
    spans = InMemorySpanExporter()
    client = make_client(mcp_cfg(tmp_path), span_exporter=spans)

    def run(value: bytes) -> tuple[list[dict], str]:
        auth, id_ = {"authorization": f"Bearer {KEY_A}"}, {b"x-request-id": value}
        body, chat = call(), {"model": "small", "messages": []}

        def headers(h):
            return {**{k.encode(): v.encode() for k, v in h.items()}, **id_}
        answers = [client.post(CHAT, json=chat, headers=headers(auth)),
                   client.post(CHAT, json=chat, headers=headers({"authorization": "Bearer sk-gw-wrong"})),
                   client.get("/v1/models", headers=headers(auth)),
                   client.post("/mcp/tools", json=body, headers=headers(hdrs(body)))]
        assert [r.status_code for r in answers] == [200, 401, 200, 200]
        lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "gateway.access"]
        audited = [e for e in events(tmp_path) if e["event"] == "request.completed"]
        roots = [s for s in spans.get_finished_spans() if s.name == "gateway.request"]
        assert (len(lines), len(audited), len(roots)) == (4, 4, 3)
        records = lines + audited + [{k.removeprefix("gateway."): v for k, v in s.attributes.items()} for s in roots]
        everything = "\n".join([caplog.text, *(json.dumps(e) for e in events(tmp_path)),
                                *(s.to_json() for s in spans.get_finished_spans())])
        return [{k: r[k] for k in (RAW, HASH, LENGTH) if k in r} for r in records], everything
    return run


@pytest.mark.parametrize("value", [UUID4, UUID4.upper(), "00000000-0000-0000-0000-000000000000",
                                   "018f2b8c-1e9d-7a4e-8f8b-7a1c2d3e4f5a", ULID, ULID.lower()])
def test_uuid_and_ulid_are_recorded_as_they_are(recorded, value):
    assert recorded(value.encode())[0] == [{RAW: value}] * 11


@pytest.mark.parametrize("value", [
    b"abc-123", b"sk-gw-MISPLACED-0000000000000000000000000000", b"req-sk-gw-MISPLACED-0000000000000000000000000",
    b"AKIAIOSFODNN7EXAMPLE", b"xAKIAIOSFODNN7EXAMPLE", b"9876543210", b"4111111111111111", b"x" * 5000,
    UUID4.replace("-", "").encode(), b"{" + UUID4.encode() + b"}", b"urn:uuid:" + UUID4.encode(),
    UUID4.encode() + b"0", b"sk-gw-" + UUID4.encode(), ULID.encode() + b"0", b"8" + ULID[1:].encode(),
    "\u202eowned".encode()])
def test_anything_else_is_a_hash_and_a_length(recorded, value):
    seen, everything = recorded(value)
    assert seen == [{HASH: hashlib.sha256(value).hexdigest()[:12], LENGTH: len(value)}] * 11
    assert value.decode("latin-1") not in everything


def test_an_empty_id_is_no_id(recorded):
    assert recorded(b"")[0] == [{}] * 11


def test_the_hash_is_of_the_bytes_as_sent():  # TestClient would encode them again
    value = b"\xff\xfe\x80"
    request = Request({"type": "http", "headers": [(b"x-request-id", value)]})
    assert _request_ids(request)[1] == {HASH: hashlib.sha256(value).hexdigest()[:12], LENGTH: 3}


def test_pattern_needs_the_whole_value():
    assert not _LOGGABLE_REQUEST_ID.fullmatch(UUID4 + "\n")  # what `$` would let through
    assert not _LOGGABLE_REQUEST_ID.fullmatch(ULID[:-1] + "\u0131")  # no letters outside ASCII
    assert not _LOGGABLE_REQUEST_ID.fullmatch(ULID[:-1] + "\u212a")  # KELVIN SIGN, which IGNORECASE equates with k


def test_pattern_time():
    t0 = time.perf_counter()
    for text in ("0" * 100_000, "0-" * 50_000, "00000000-" + "0000-" * 20_000):
        assert not _LOGGABLE_REQUEST_ID.fullmatch(text)
    assert time.perf_counter() - t0 < 0.5
