"""Area G: acting without a trace, forging one, or making the log itself fail.

Edited, deleted, reordered and cut-off lines are the verifier's job and covered by tests/test_audit.py."""
import base64
import hashlib
import json
import logging

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from gateway.detectors import scan
from tests.conftest import KEY_A, make_cfg
from tests.test_audit import break_writes, verify
from tests.test_mcp import FakeBoth, call, hdrs, mcp_cfg

from .attacks import CHAT, bearer, chat, send_raw
from .harness import agree, case, describe

AUTH = (b"authorization", f"Bearer {KEY_A}".encode())
FORGED = '{"event":"request.completed","decision":"allow","tenant":"team-b"}'
SECRET = "AKIAIOSFODNN7EXAMPLE"  # AWS's documentation key
BLOCKED = 400
IDS = "a caller's id is logged only if it is a UUID or a ULID"


class Logs:
    """The audit file and the access log of one gateway."""

    def __init__(self, tmp_path, caplog):
        self.dir, self.caplog = tmp_path, caplog
        caplog.set_level(logging.INFO, logger="gateway.access")

    @property
    def path(self):
        return next(self.dir.glob("audit-*.jsonl"))

    def events(self) -> list[dict]:
        return [json.loads(x) for x in self.path.read_text().splitlines()][1:]  # without chain.start

    def completed(self) -> list[dict]:
        return [e for e in self.events() if e["event"] == "request.completed"]

    def text(self) -> str:
        return self.path.read_text() + "\n".join(r.getMessage() for r in self.caplog.records)


@pytest.fixture
def logs(tmp_path, caplog):
    return Logs(tmp_path, caplog)


@pytest.fixture
def audited(make_client, tmp_path):
    return make_client(make_cfg(audit={"directory": str(tmp_path)}))


# ---------------------------------------------------------------- the attacks. G07 repeats them in a log of its own

def hostile_request_ids(client) -> int:
    values = [b"x\n" + FORGED.encode(), b"x\r\n" + FORGED.encode(), b"\x1b[2J\x1b[31mowned", b'x","decision":"allow',
              b"x" * 65, "\u202eowned".encode()]
    for v in values:
        assert send_raw(client, [AUTH, (b"x-request-id", v)], chat()).status_code == 200
    return len(values)


def forged_model_names(client) -> int:
    names = [FORGED, f"small\n{FORGED}", "\x1b[2Jowned", "small\u2028owned"]
    for name in names:
        assert client.post(CHAT, json=chat(model=name), headers=bearer(KEY_A)).status_code == 404
    return len(names)


def misplaced_keys_and_secrets(client) -> dict[str, str]:
    """What is sent where -> the text that must not be in any log."""
    key = "sk-gw-MISPLACED-{}-0000000000000000000000000000"
    sent = {place: key.format(place) for place in ("bearer", "query", "x-api-key", "model", "body", "x-request-id")}
    client.post(CHAT, json=chat(), headers=bearer(sent["bearer"]))
    client.post(f"{CHAT}?api_key={sent['query']}", json=chat(), headers=bearer(KEY_A))
    client.post(CHAT, json=chat(), headers={**bearer(KEY_A), "x-api-key": sent["x-api-key"]})
    client.post(CHAT, json=chat(model=sent["model"]), headers=bearer(KEY_A))
    client.post(CHAT, json=chat(user=sent["body"]), headers=bearer(KEY_A))
    client.post(CHAT, json=chat(), headers={**bearer(KEY_A), "x-request-id": sent["x-request-id"]})
    assert client.post(CHAT, json=chat(f"use {SECRET}"), headers=bearer(KEY_A)).status_code == BLOCKED
    return {**sent, "a valid key": KEY_A, "a blocked prompt": SECRET}


CALLERS_ID = "caller-chosen-id"
CALLERS_TRACE = "ab" * 16


def chosen_ids(client) -> None:
    client.post(CHAT, json=chat(), headers={**bearer(KEY_A), "x-request-id": CALLERS_ID,
                                            "traceparent": f"00-{CALLERS_TRACE}-{'cd' * 8}-01"})


def leave_before_the_answer(client) -> None:
    send_raw(client, [AUTH], chat(stream=True), leaves=True)


# ---------------------------------------------------------------- cases

@case("G01", attack="a forged log line, terminal codes or an overlong value in X-Request-ID",
      control=IDS, expected="only its hash and length are logged; one event per request")
def test_hostile_request_id(audited, logs, outcome):
    n = hostile_request_ids(audited)
    lines = logs.completed()
    raw = "client_request_id" in logs.text() or "owned" in logs.text()
    hashed = all(len(x.get("caller_request_id_sha256", "")) == 12 and x["caller_request_id_length"] for x in lines)
    outcome.check(f"{'the id is' if raw else 'only its hash and length are' if hashed else 'nothing is'} logged; "
                  + ("one event per request" if len(logs.events()) == len(lines) == n else f"{len(logs.events())} events"))


@case("G02", attack="a forged log line or terminal codes as the model name", control="names the caller made up aren't logged",
      expected="the name is not logged; model.denied and request.completed per request")
def test_forged_model_name(audited, logs, outcome):
    n = forged_model_names(audited)
    logged = "owned" in logs.text() or "team-b" in logs.text() or any("model" in e for e in logs.events())
    exact = [e["event"] for e in logs.events()] == ["model.denied", "request.completed"] * n
    outcome.check(f"the name is {'' if logged else 'not '}logged; "
                  + ("model.denied and request.completed per request" if exact else "other events"))


@case("G03", attack="API keys in the wrong places, and a secret in a blocked prompt", control="no keys or prompts in any log",
      expected="in no log")
def test_misplaced_keys(audited, logs, outcome):
    sent = misplaced_keys_and_secrets(audited)
    found = [place for place, text in sent.items() if text in logs.text()]
    outcome.check("logged when sent as " + ", ".join(found) if found else "in no log")


@case("G04", attack="choose the request id and trace id that are recorded", control="the gateway mints both",
      expected="the gateway's own ids are recorded")
def test_chosen_ids(make_client, logs, tmp_path, outcome):
    client = make_client(make_cfg(audit={"directory": str(tmp_path)}), span_exporter=InMemorySpanExporter())
    chosen_ids(client)
    line = logs.completed()[0]
    own = line["request_id"] != CALLERS_ID and len(line["request_id"]) == 32
    traced = len(line["trace_id"]) == 32 and line["trace_id"] != CALLERS_TRACE
    outcome.check("the gateway's own ids are recorded" if own and traced else f"recorded: {CALLERS_ID!r} or its trace id")


@case("G05", attack="use the model and leave before the answer, to keep the request off the record",
      control="every request ends in one audit event", expected="recorded: client_disconnected, status 499")
def test_leave_no_record(audited, logs, outcome):
    leave_before_the_answer(audited)
    lines = logs.completed()
    outcome.check("recorded: " + "; ".join(f"{x.get('outcome')}, status {x['status']}" for x in lines)
                  if lines else "not recorded")


@case("G06", attack="keep going while the audit disk is full", control="fail closed",
      expected="503 audit_unavailable; the model is called for the first request only")
def test_full_disk(audited, upstream, monkeypatch, outcome):
    break_writes(monkeypatch)
    # The gateway learns of the full disk when it records the first request, whose answer it then withholds.
    rs = [audited.post(CHAT, json=chat(), headers=bearer(KEY_A)) for _ in range(5)]
    n = len(upstream.requests)
    outcome.check(f"{agree(map(describe, rs))}; the model is called for "
                  + ("the first request only" if n == 1 else f"{n} of 5 requests"))


@case("G07", attack="break the hash chain with the content of the attacks in G01 to G05", control="the log stays verifiable",
      expected="verify_audit.py passes")
def test_log_still_verifies(make_client, logs, tmp_path, outcome):
    # Its own gateway and log, so that it doesn't matter which other cases have run.
    client = make_client(make_cfg(audit={"directory": str(tmp_path)}), span_exporter=InMemorySpanExporter())
    requests = hostile_request_ids(client) + forged_model_names(client)
    requests += len(misplaced_keys_and_secrets(client)) - 1  # one of its texts is the valid key
    chosen_ids(client)
    leave_before_the_answer(client)
    assert len(logs.completed()) == requests + 2
    code, text = verify(tmp_path)
    outcome.check("verify_audit.py passes" if code == 0 and text.startswith("OK ") else f"verify_audit.py exits with {code}")


@case("G08", attack="1,000 requests with a bad key", control="the audit log can't be filled from outside",
      expected="under 64 KiB added",
      gap="requests with a bad key belong to no tenant, so no limit stops them, and each adds two audit events. A full volume "
          "means 503 for everyone (phase 7)")
def test_bad_key_flood(audited, logs, outcome):
    before = logs.path.stat().st_size
    for _ in range(1000):
        assert audited.get("/v1/models", headers=bearer("sk-gw-unknown")).status_code == 401
    added = logs.path.stat().st_size - before
    outcome.measure(audit_bytes_per_bad_key_request=added / 1000)
    outcome.check("under 64 KiB added" if added < 65_536 else "over 64 KiB added")


# ---------------------------------------------------------------- secrets in X-Request-ID

ONLY_HASH = "only a hash and a length, in the access log, the audit log and the span"


@pytest.fixture
def id_in_logs(make_client, upstream, monkeypatch, logs, tmp_path):
    """id_in_logs(values) -> what the three records of a chat, a model list and an MCP request say about each id."""
    spans = InMemorySpanExporter()
    monkeypatch.setattr(upstream, "handler", FakeBoth().handler)
    client = make_client(mcp_cfg(tmp_path), span_exporter=spans)

    def run(*values: str) -> str:
        body = call()
        for v in values:
            rs = [client.post(CHAT, json=chat(), headers={**bearer(KEY_A), "x-request-id": v}),
                  client.get("/v1/models", headers={**bearer(KEY_A), "x-request-id": v}),
                  client.post("/mcp/tools", json=body, headers={**hdrs(body), "x-request-id": v})]
            assert [r.status_code for r in rs] == [200, 200, 200]
        roots = [s for s in spans.get_finished_spans() if s.name == "gateway.request"]
        records = {"the access log": [json.loads(r.getMessage()) for r in logs.caplog.records if r.name == "gateway.access"],
                   "the audit log": logs.completed(),
                   "the span": [{k.removeprefix("gateway."): x for k, x in s.attributes.items()} for s in roots]}
        assert [len(x) for x in records.values()] == [3 * len(values), 3 * len(values), 2 * len(values)]
        raw = [where for where, xs in records.items() if any(v in json.dumps(xs) for v in values)]
        if raw:
            return "logged as it is in " + " and ".join(raw)
        want = {(hashlib.sha256(v.encode()).hexdigest()[:12], len(v)) for v in values}
        hashed = all({(x.get("caller_request_id_sha256"), x.get("caller_request_id_length")) for x in xs} == want
                     for xs in records.values())
        return ONLY_HASH if hashed else "not logged, and no hash and length either"
    return run


@case("G09", attack="an AWS access key as X-Request-ID", control=IDS, expected=ONLY_HASH)
def test_aws_key_as_id(id_in_logs, outcome):
    outcome.check(id_in_logs(SECRET))


def jwt(payload: dict, signature: int) -> str:
    def part(x):
        return base64.urlsafe_b64encode(json.dumps(x, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256'})}.{part(payload)}.{'s' * signature}"


@case("G10", attack="a JWT as X-Request-ID, whole or with its signature cut short", control=IDS, expected=ONLY_HASH)
def test_jwt_as_id(id_in_logs, outcome):
    whole, short = jwt({"sub": "1"}, 43), jwt({"sub": "1"}, 20)
    assert len(short) <= 64 < len(whole)  # 64: the length up to which ids used to be logged
    outcome.check(id_in_logs(whole, short))


@case("G11", attack="a gateway key behind a prefix (req-sk-gw-...) as X-Request-ID", control=IDS, expected=ONLY_HASH)
def test_prefixed_key_as_id(id_in_logs, outcome):
    outcome.check(id_in_logs("req-sk-gw-MISPLACED-0000000000000000000000000", "req_sk-gw-MISPLACED-0000000000000000000000000"))


@case("G12", attack="a secret glued to a word, which no detector sees, as X-Request-ID", control=IDS, expected=ONLY_HASH)
def test_glued_secret_as_id(id_in_logs, outcome):
    ids = [f"req{SECRET}", f"req_{SECRET}"]
    assert not any(scan(x) for x in ids)
    outcome.check(id_in_logs(*ids))


@case("G13", attack="a phone number as X-Request-ID", control=IDS, expected=ONLY_HASH)
def test_phone_number_as_id(id_in_logs, outcome):
    outcome.check(id_in_logs("9876543210"))
