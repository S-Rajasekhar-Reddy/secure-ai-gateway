import json
import time

import pytest
from pydantic import ValidationError

from gateway.config import InputPolicy
from gateway.errors import GatewayError
from gateway.inspection import inspect_input

from .conftest import KEY_A, KEY_B, make_cfg

CHAT = "/v1/chat/completions"
COMPLETIONS = "/v1/completions"
H = {"authorization": f"Bearer {KEY_A}"}
AWS = "AKIAIOSFODNN7EXAMPLE"
DEFAULT = InputPolicy(secrets="block", pii="redact", injection="flag")


def chat(content, model="Qwen/Qwen3-8B-FP8"):
    return {"model": model, "messages": [{"role": "user", "content": content}]}


def sent(upstream) -> dict:
    return json.loads(upstream.last.content)


# ---------------------------------------------------------------- inspect_input (unit)

def test_redacts_pii_in_every_text_slot_with_shared_numbering():
    body = {"messages": [
        {"role": "system", "content": "Support bot."},
        {"role": "user", "content": "I'm a@b.io, call +91 98765 43210"},
        {"role": "assistant", "content": "Noted."},
        {"role": "user", "content": [{"type": "text", "text": "cc a@b.io and c@d.io"},
                                     {"type": "image_url", "image_url": {"url": "data:,a@b.io"}}]},
    ]}
    report = inspect_input(body, DEFAULT)
    m = body["messages"]
    assert m[1]["content"] == "I'm [EMAIL_1], call [PHONE_1]"
    assert m[3]["content"][0]["text"] == "cc [EMAIL_1] and [EMAIL_2]"
    assert m[3]["content"][1]["image_url"]["url"] == "data:,a@b.io"  # images are not scanned (known gap)
    assert report.log_fields() == {"input_findings": {"email": 3, "phone": 1}, "input_actions": {"pii": "redact"}}


def test_completion_prompts_string_and_batch():
    body = {"prompt": "mail a@b.io"}
    inspect_input(body, DEFAULT)
    assert body["prompt"] == "mail [EMAIL_1]"
    body = {"prompt": ["x a@b.io", [1, 2, 3], "y a@b.io"]}
    inspect_input(body, DEFAULT)
    assert body["prompt"] == ["x [EMAIL_1]", [1, 2, 3], "y [EMAIL_1]"]


def test_block_raises_and_leaves_body_untouched():
    body = chat(f"key {AWS} and mail a@b.io")
    with pytest.raises(GatewayError) as e:
        inspect_input(body, DEFAULT)
    err = e.value
    assert (err.status, err.code) == (400, "content_blocked")
    assert "aws_access_key" in err.message and AWS not in err.message
    assert err.log_fields == {"input_findings": {"aws_access_key": 1, "email": 1},
                              "input_actions": {"secrets": "block", "pii": "redact"}}
    assert body["messages"][0]["content"] == f"key {AWS} and mail a@b.io"


def test_flag_counts_without_changing_text():
    body = chat("mail a@b.io")
    report = inspect_input(body, InputPolicy(secrets="flag", pii="flag"))
    assert body["messages"][0]["content"] == "mail a@b.io"
    assert report.log_fields()["input_actions"] == {"pii": "flag"}


def test_off_ignores_category():
    body = chat(f"mail a@b.io key {AWS}")
    report = inspect_input(body, InputPolicy(secrets="off", pii="redact"))
    assert body["messages"][0]["content"] == f"mail [EMAIL_1] key {AWS}"
    assert report.log_fields()["input_findings"] == {"email": 1}


def test_clean_request_has_no_log_fields():
    assert inspect_input(chat("hello"), DEFAULT).log_fields() == {}


# ---------------------------------------------------------------- config

def test_policy_merge_tenant_over_gateway_over_builtin():
    cfg = make_cfg(inspection={"input": {"pii": "flag"}})
    raw = cfg.model_dump()
    raw["tenants"][1]["inspection"] = {"input": {"secrets": "redact"}}
    cfg = type(cfg).model_validate(raw)
    a, b = cfg.tenants
    assert cfg.input_policy_for(a) == InputPolicy(secrets="block", pii="flag", injection="flag")
    assert cfg.input_policy_for(b) == InputPolicy(secrets="redact", pii="flag", injection="flag")


def test_inspection_can_be_disabled_and_rejects_unknown_actions():
    assert make_cfg(inspection={"enabled": False}).input_policy_for(make_cfg().tenants[0]) is None
    with pytest.raises(ValidationError):
        make_cfg(inspection={"input": {"pii": "mask"}})
    with pytest.raises(ValidationError):
        make_cfg(inspection={"output": {"injection": "flag"}})  # injection is an input-only category
    with pytest.raises(ValidationError):
        make_cfg(inspection={"input": {"injection": "redact"}})  # nothing to redact
    with pytest.raises(ValidationError):
        make_cfg(inspection={"injection_threshold": 0})


# ---------------------------------------------------------------- through the gateway

def test_gateway_redacts_before_forwarding(client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    r = client.post(CHAT, headers=H, json=chat("Refund card 4111 1111 1111 1111 for a@b.io"))
    assert r.status_code == 200
    assert sent(upstream)["messages"][0]["content"] == "Refund card [CARD_NUMBER_1] for [EMAIL_1]"
    entry = json.loads(caplog.records[-1].getMessage())
    assert entry["input_findings"] == {"card_number": 1, "email": 1}
    # Whole values, not fragments: the line also has a random hex request_id, which can contain "4111".
    line = caplog.records[-1].getMessage()
    assert not any(value in line for value in ("4111 1111 1111 1111", "4111111111111111", "a@b.io"))


def test_gateway_blocks_secret_with_400_and_never_calls_upstream(client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    r = client.post(CHAT, headers=H, json=chat(f"debug this: aws_access_key_id={AWS}"))
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "content_blocked" and err["type"] == "invalid_request_error"
    assert AWS not in r.text
    assert upstream.requests == []
    entry = json.loads(caplog.records[-1].getMessage())
    assert entry["status"] == 400 and entry["input_findings"] == {"aws_access_key": 1}
    assert entry.get("tokens_reserved") is None  # blocked before any tokens were reserved


def test_gateway_completions_endpoint_is_inspected(client, upstream):
    r = client.post(COMPLETIONS, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "prompt": "PAN ABCPE1234F"})
    assert r.status_code == 200 and sent(upstream)["prompt"] == "PAN [PAN_1]"


def test_tenant_override_applies_through_gateway(make_client, upstream):
    cfg = make_cfg()
    raw = cfg.model_dump()
    raw["tenants"][1]["inspection"] = {"input": {"pii": "off", "secrets": "flag"}}
    c = make_client(type(cfg).model_validate(raw))
    r = c.post(CHAT, headers={"authorization": f"Bearer {KEY_B}"}, json=chat(f"a@b.io {AWS}", model="small"))
    assert r.status_code == 200
    assert sent(upstream)["messages"][0]["content"] == f"a@b.io {AWS}"


def test_estimate_uses_redacted_text(make_client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    c = make_client(make_cfg(max_body_bytes=8192, inspection={"input": {"secrets": "redact"}}))

    def reserved(content):
        assert c.post(CHAT, headers=H, json=chat(content)).status_code == 200
        return json.loads(caplog.records[-1].getMessage())["tokens_reserved"]

    pem = "-----BEGIN PRIVATE KEY-----\n" + "A" * 4000 + "\n-----END PRIVATE KEY-----"
    with_key = reserved(pem)
    assert sent(upstream)["messages"][0]["content"] == "[PRIVATE_KEY_1]"
    # ~4 KB of key would add ~1000 tokens to the estimate; redacted, it adds a handful.
    assert with_key - reserved("hi") < 10


def test_unfinished_key_is_redacted_to_the_end_of_the_text():
    key = "-----BEGIN PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA\n" * 5
    body = {"messages": [{"role": "user", "content": f"my key: {key}"}, {"role": "user", "content": "thanks"}]}
    report = inspect_input(body, InputPolicy(secrets="redact", pii="redact", injection="off"))
    assert [m["content"] for m in body["messages"]] == ["my key: [PRIVATE_KEY_1]", "thanks"]
    assert report.counts == {"private_key": 1}


# ---------------------------------------------------------------- a message in parts

REDACT = InputPolicy(secrets="redact", pii="redact", injection="off")


def redacted(*texts, policy=REDACT):
    body = {"messages": [{"role": "user", "content": [{"type": "text", "text": t} for t in texts]}]}
    report = inspect_input(body, policy)
    return [p["text"] for p in body["messages"][0]["content"]], dict(report.counts)


@pytest.mark.parametrize("texts,want,counts", [
    ((AWS[:5], AWS[5:]), ["[AWS_ACCESS_KEY_1]"] * 2, {"aws_access_key": 1}),
    (("a", "", AWS[:5], "", AWS[5:], "b"), ["a", "", "[AWS_ACCESS_KEY_1]", "", "[AWS_ACCESS_KEY_1]", "b"],
     {"aws_access_key": 1}),
    (("k ", AWS[:5], "", AWS[5:9], AWS[9:] + " a@b.io"),
     ["k ", "[AWS_ACCESS_KEY_1]", "", "[AWS_ACCESS_KEY_1]", "[AWS_ACCESS_KEY_1] [EMAIL_1]"], {"aws_access_key": 1, "email": 1}),
    # the first half is a key on its own, but the rest belongs to it
    (("sk-" + "a" * 25, "b" * 20 + " x"), ["[API_KEY_1]", "[API_KEY_1] x"], {"api_key": 1}),
    # what is whole in one part stays as it was, whatever the part before it ends with
    (("mail", "a@b.io"), ["mail", "[EMAIL_1]"], {"email": 1}),
    (("id 5", "4111 1111 1111 1111"), ["id 5", "[CARD_NUMBER_1]"], {"card_number": 1}),
    (("c@d.io", " and ", "a@b.io, c@d.io"), ["[EMAIL_1]", " and ", "[EMAIL_2], [EMAIL_1]"], {"email": 3}),
    (("-----BEGIN PRIVATE KEY-----\n", "MIIEow" * 9, "\nmore"), ["[PRIVATE_KEY_1]"] * 3, {"private_key": 1}),
    (("Is -----BEGIN PRIVATE KEY----- right?", " Yes."), ["Is -----BEGIN PRIVATE KEY----- right?", " Yes."], {}),
    (("one", "two", "three"), ["one", "two", "three"], {}),
])
def test_values_that_cross_a_border(texts, want, counts):
    assert redacted(*texts) == (want, counts)


def test_same_value_gets_the_same_placeholder_split_or_not():
    body = {"messages": [{"role": "user", "content": [{"type": "text", "text": "a@b."}, {"type": "text", "text": "io"}]},
                         {"role": "user", "content": "a@b.io"}]}
    inspect_input(body, REDACT)
    assert [p["text"] for p in body["messages"][0]["content"]] == ["[EMAIL_1]"] * 2
    assert body["messages"][1]["content"] == "[EMAIL_1]"


@pytest.mark.parametrize("texts", [["a"] * 30_000, ["a@b.i", "o "] * 7_000, ["sk-" + "a" * 25] * 3_500, ["a" * 50_000] * 2,
                                   ["AKIAIOSFO", "DNN7EXAMPLE "] * 5_000],
                         ids=["letters", "split-emails", "keys", "long", "split-keys"])
def test_many_parts_stay_linear(texts):
    t = time.perf_counter()
    redacted(*texts)
    assert time.perf_counter() - t < 0.5


# ---------------------------------------------------------------- content that can't be read

@pytest.mark.parametrize("content,names", [
    ([{"type": "refusal", "refusal": "x"}], "type 'refusal'"), ([{"type": "x" * 500}], f"type '{'x' * 40}'."),
    (["x"], "not an object"), ([{"text": "x"}], "without a type"), ({"type": "text"}, "neither a string nor a list"),
    (5, "neither a string nor a list"), ([{"type": "text", "text": None}], "not a string"),
])
def test_unknown_content_is_refused_by_name_and_not_logged(client, upstream, caplog, content, names):
    caplog.set_level("INFO", logger="gateway.access")
    body = {**chat("hi"), "messages": [{"role": "system", "content": "hi"}, {"role": "user", "content": content}]}
    r = client.post(CHAT, headers=H, json=body)
    err = r.json()["error"]
    assert (r.status_code, err["code"], err["type"]) == (400, "unsupported_content_part", "invalid_request_error")
    assert err["message"].startswith("messages[1] has ") and names in err["message"]
    assert upstream.requests == [] and json.loads(caplog.records[-1].getMessage())["error"] == "unsupported_content_part"
    assert "refusal" not in caplog.text and "xxx" not in caplog.text


@pytest.mark.parametrize("content", ["hi", None, [], [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}],
                                     [{"type": "image_url", "image_url": {"url": "https://example.com/a.png"}, "uuid": "1"}]])
def test_known_content_passes_unchanged(client, upstream, content):
    assert client.post(CHAT, headers=H, json=chat(content)).status_code == 200
    assert sent(upstream)["messages"][0]["content"] == content


@pytest.mark.parametrize("inspection", [{"enabled": False}, {"input": {"secrets": "off", "pii": "off", "injection": "off"}}])
def test_unknown_content_passes_if_input_inspection_is_off(make_client, upstream, inspection):
    c = make_client(make_cfg(inspection=inspection))
    assert c.post(CHAT, headers=H, json=chat(["x"])).status_code == 200 and sent(upstream)["messages"][0]["content"] == ["x"]
