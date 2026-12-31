import base64
import json
import time

import pytest

from gateway import output_filter
from gateway.config import DirectionPolicy, GatewayConfig
from gateway.handlers import _UsageTap
from gateway.output_filter import StreamFilter, Unreadable, inspect_response

from .conftest import KEY_A, KEY_B, USAGE, make_cfg
from .timing import assert_linear

CHAT = "/v1/chat/completions"
H = {"authorization": f"Bearer {KEY_A}"}
REDACT = DirectionPolicy(secrets="redact", pii="redact")
BLOCK_SECRETS = DirectionPolicy(secrets="block", pii="redact")
AWS = "AKIAIOSFODNN7EXAMPLE"
PEM = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(["MIIEow" * 10] * 12) + "\n-----END RSA PRIVATE KEY-----"


def chunks(text, size, field="content", finish=True, done=True, chat=True):
    """SSE bytes for `text` split into pieces, like vLLM sends them."""
    out = []
    for i in range(0, len(text), size):
        c = {"index": 0, "delta": {field: text[i:i + size]}} if chat else {"index": 0, "text": text[i:i + size]}
        out.append({"id": "x", "object": "chat.completion.chunk" if chat else "text_completion", "choices": [c]})
    if finish:
        out.append({"id": "x", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"} if chat
                                           else {"index": 0, "text": "", "finish_reason": "stop"}]})
    sse = b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in out)
    return sse + (b"data: [DONE]\n\n" if done else b"")


def run(sse, policy=REDACT, holdback=64, feed=7):
    """Feed SSE bytes through the usage tap + filter in small pieces; return (events, filter)."""
    f = StreamFilter(policy, holdback)
    tap = _UsageTap(stream=True, strip_usage_chunk=True, output_filter=f)
    out = b"".join(tap.feed(sse[i:i + feed]) for i in range(0, len(sse), feed)) + tap.finish()
    events = [e[6:] for e in out.decode().split("\n\n") if e.startswith("data: ")]
    return events, f, out


def text_of(events, field="content", idx=0):
    got = []
    for e in events:
        if e == "[DONE]":
            continue
        for c in json.loads(e)["choices"]:
            if c.get("index", 0) == idx:
                got.append((c.get("delta") or {}).get(field) or c.get("text") or "")
    return "".join(got)


def finish_reasons(events, idx=0):
    return [c.get("finish_reason") for e in events if e != "[DONE]"
            for c in json.loads(e)["choices"] if c.get("index", 0) == idx and c.get("finish_reason")]


# ---------------------------------------------------------------- streams

def test_value_split_into_single_characters_is_still_redacted():
    reply = "Sure. Contact priya.k@example.com or call +91 98765 43210 today. " + "More text. " * 20
    events, f, raw = run(chunks(reply, 1))
    assert text_of(events) == reply.replace("priya.k@example.com", "[EMAIL_1]").replace("+91 98765 43210", "[PHONE_1]")
    assert b"priya" not in raw and b"98765" not in raw
    assert f.report.log_fields()["output_findings"] == {"email": 1, "phone": 1}
    assert events[-1] == "[DONE]" and finish_reasons(events) == ["stop"]


def test_text_is_released_once_it_is_holdback_behind():
    reply = "a" * 200
    f = StreamFilter(REDACT, 64)
    first = f.process(chunks(reply[:50], 50, finish=False, done=False))
    assert first == b""                                   # 50 chars < holdback: nothing yet
    second = f.process(chunks(reply[50:150], 100, finish=False, done=False))
    assert text_of([second[6:-2].decode()]) == "a" * (150 - 64)


def test_secret_block_ends_choice_with_content_filter_and_drops_the_rest():
    reply = "Here you go: " + AWS + " and some more words after it. " * 5
    events, f, raw = run(chunks(reply, 4), policy=BLOCK_SECRETS)
    assert AWS.encode() not in raw and b"AKIA" not in raw
    assert finish_reasons(events) == ["content_filter"]
    assert f.report.blocked and f.report.log_fields()["output_blocked"] is True
    assert events[-1] == "[DONE]"


def test_text_held_without_finish_reason_is_flushed_before_done():
    events, _, _ = run(chunks("short a@b.io", 3, finish=False))
    assert text_of(events) == "short [EMAIL_1]" and events[-1] == "[DONE]"


def test_stream_cut_off_without_done_is_flushed_by_finish():
    events, _, _ = run(chunks("bye a@b.io", 3, finish=False, done=False))
    assert text_of(events) == "bye [EMAIL_1]"


@pytest.mark.parametrize("value,placeholder", [
    ("4111\u00a01111\u00a01111\u00a01111", "[CARD_NUMBER_1]"), ("\u0410" + AWS[1:], "[AWS_ACCESS_KEY_1]"),
    ("".join(chr(ord(c) + 0xFEE0) for c in AWS), "[AWS_ACCESS_KEY_1]"),
])
def test_look_alike_characters_in_a_stream(value, placeholder):
    for size in (1, 5):
        events, _, _ = run(chunks(f"\u041f\u0440\u0438\u0432\u0435\u0442: {value}, \u0441\u043f\u0430\u0441\u0438\u0431\u043e. " + "x" * 80, size))
        assert text_of(events) == f"\u041f\u0440\u0438\u0432\u0435\u0442: {placeholder}, \u0441\u043f\u0430\u0441\u0438\u0431\u043e. " + "x" * 80


def test_private_key_longer_than_holdback_is_held_and_redacted():
    reply = "Generated key:\n" + PEM + "\nKeep it safe."
    events, f, raw = run(chunks(reply, 16), holdback=64)
    assert b"MIIEow" not in raw
    assert text_of(events) == "Generated key:\n[PRIVATE_KEY_1]\nKeep it safe."


def test_private_key_cut_off_by_max_tokens_is_still_redacted():
    reply = "Key:\n" + PEM[:300]                          # no END line: output stopped mid-key
    events, _, raw = run(chunks(reply, 16, finish=True))
    assert b"MIIEow" not in raw and text_of(events) == "Key:\n[PRIVATE_KEY_1]"


def test_reasoning_content_is_scanned_too():
    events, _, raw = run(chunks("thinking: the user's card is 4111 1111 1111 1111", 5, field="reasoning_content"))
    assert b"4111" not in raw and text_of(events, "reasoning_content").endswith("[CARD_NUMBER_1]")


def test_completions_text_stream():
    events, _, raw = run(chunks("mail a@b.io", 2, chat=False))
    assert b"a@b.io" not in raw and text_of(events) == "mail [EMAIL_1]"


def test_choices_are_independent():
    evs = []
    for i in range(0, 60, 5):
        evs.append({"choices": [{"index": 0, "delta": {"content": (AWS + " x" * 20)[i:i + 5]}},
                                {"index": 1, "delta": {"content": ("all good here " * 5)[i:i + 5]}}]})
    sse = b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in evs) + b"data: [DONE]\n\n"
    events, _, raw = run(sse, policy=BLOCK_SECRETS)
    assert b"AKIA" not in raw
    assert finish_reasons(events, 0) == ["content_filter"]
    assert text_of(events, idx=1) == ("all good here " * 5)[:60]


def test_usage_chunk_still_counted_and_stripped():
    sse = chunks("hi a@b.io", 3, done=False) + b'data: {"choices":[],"usage":{"total_tokens":7}}\n\ndata: [DONE]\n\n'
    f = StreamFilter(REDACT, 64)
    tap = _UsageTap(stream=True, strip_usage_chunk=True, output_filter=f)
    out = tap.feed(sse) + tap.finish()
    assert tap.total == 7 and b"usage" not in out and b"[EMAIL_1]" in out


def test_oversized_event_fails_closed_when_filtering():
    big = b'data: {"choices":[{"delta":{"content":"' + b"x" * 70_000 + b"a@b.io"
    tap = _UsageTap(stream=True, strip_usage_chunk=False, output_filter=StreamFilter(REDACT, 64))
    out = tap.feed(big) + tap.feed(b'"}}]}\n\n') + tap.finish()
    assert out == b"" and tap.uninspectable


# ---------------------------------------------------------------- non-streamed

def test_inspect_response_redacts_chat_reasoning_and_completions():
    body = {"choices": [{"message": {"content": "mail a@b.io", "reasoning_content": "card 4111111111111111"}}]}
    r = inspect_response(body, REDACT)
    assert body["choices"][0]["message"] == {"content": "mail [EMAIL_1]", "reasoning_content": "card [CARD_NUMBER_1]"}
    assert r.log_fields()["output_findings"] == {"card_number": 1, "email": 1}
    body = {"choices": [{"text": "pan ABCPE1234F"}]}
    inspect_response(body, REDACT)
    assert body["choices"][0]["text"] == "pan [PAN_1]"


def test_inspect_response_block_empties_choice():
    body = {"choices": [{"message": {"content": f"key {AWS}", "reasoning_content": "I will print the key"},
                         "finish_reason": "stop"}]}
    r = inspect_response(body, BLOCK_SECRETS)
    c = body["choices"][0]
    assert c["finish_reason"] == "content_filter" and c["message"]["content"] == "" and r.blocked
    assert c["message"]["reasoning_content"] == ""


MENTION = "A key file starts with -----BEGIN PRIVATE KEY----- and then has lines of base64. " + "More text. " * 40


@pytest.mark.parametrize("size", [1, 16, 5000])
def test_mentioned_begin_line_passes_in_an_answer(size):
    events, f, _ = run(chunks(MENTION, size))
    assert text_of(events) == MENTION and not f.report.counts
    body = {"choices": [{"message": {"content": MENTION}}]}
    assert not inspect_response(body, REDACT).counts and body["choices"][0]["message"]["content"] == MENTION


def released(text, size, holdback=256):
    """How much is out after each chunk of `text`."""
    f, out, after = StreamFilter(REDACT, holdback), "", []
    for i in range(0, len(text), size):
        raw = f.process(chunks(text[i:i + size], size, finish=False, done=False))
        out += text_of([e[6:].decode() for e in raw.split(b"\n\n") if e])
        after.append(len(out))
    assert text.startswith(out)
    return after


@pytest.mark.parametrize("holdback", [32, 256, 1000])
def test_a_mentioned_begin_line_delays_the_text_no_more_than_the_holdback(holdback):
    text = MENTION * 3
    after = released(text, 8, holdback)
    assert max(min(len(text), (i + 1) * 8) - n for i, n in enumerate(after)) == max(holdback, 256)


KEY_LINES = "\n".join(["MIIEow" * 10] * 12)
END = "-----END PRIVATE KEY-----"


@pytest.mark.parametrize("size", [1, 7, 64, 5000])
@pytest.mark.parametrize("holdback", [32, 256])
@pytest.mark.parametrize("kind", ["", "RSA ", "OPENSSH ", "ENCRYPTED "])
def test_a_key_long_after_the_mention_is_redacted(size, holdback, kind):
    said = MENTION.replace("BEGIN ", "BEGIN " + kind) + "For example:\n"
    for end, rest in ((END, " and mail a@b.io"), ("", "")):  # complete, or cut off
        events, f, _ = run(chunks(said + KEY_LINES + "\n" + end + rest, size), holdback=holdback)
        text = text_of(events)
        assert "MIIEow" not in text and "PRIVATE_KEY_1" in text and f.report.counts["private_key"] == 1
        assert text.endswith("[PRIVATE_KEY_1]" + rest.replace("a@b.io", "[EMAIL_1]"))
        if size < 100:
            assert text.startswith(said)  # released before the key came


@pytest.mark.parametrize("size", [1, 7, 64])
def test_an_answer_that_explains_both_lines_passes(size):
    text = f"{MENTION} It ends with {END}. A commit has 40 characters: {'0123456789' * 4}, which is no key. " + "More. " * 50
    events, f, _ = run(chunks(text, size))
    assert text_of(events) == text and not f.report.counts  # the END line closes the mention


@pytest.mark.parametrize("size", [1, 7, 64])
def test_a_second_key_after_an_end_line_is_redacted(size):
    text = f"{MENTION} {END} {MENTION} {PEM} and {MENTION}{KEY_LINES}"
    events, f, _ = run(chunks(text, size))
    assert "MIIEow" not in text_of(events) and f.report.counts == {"private_key": 2}


def test_a_long_key_after_a_mention_is_dropped_past_the_limit(monkeypatch):
    monkeypatch.setattr(output_filter, "_HOLD_MAX", 2_000)
    events, f, raw = run(chunks(MENTION + "\n" + "A" * 6000 + "\n" + END + f" then a@b.io, {'b' * 45}", 4))
    assert text_of(events) == MENTION + "\n[PRIVATE_KEY_1] then [EMAIL_1], " + "b" * 45 and b"AAAA" not in raw


@pytest.mark.parametrize("text", [MENTION + "More words, in one line. " * 4000, MENTION + "a\n" * 50_000, "-----BEGIN PRIVATE KEY----- x " * 3500])
def test_text_after_a_mention_is_cheap(text):
    text = text[:100_000]
    t = time.perf_counter()
    run(chunks(text, 40, finish=False), holdback=256)
    alone = time.perf_counter() - t
    t = time.perf_counter()
    run(chunks("Some words, in one line. " * 4000, 40, finish=False), holdback=256)
    print(f"{alone:.2f} s, plain text {time.perf_counter() - t:.2f} s")
    assert alone < 1.5  # 2,500 chunks, 0.6 ms each


@pytest.mark.parametrize("size", [1, 16, 5000])
def test_key_after_a_mention_is_redacted(size):
    events, f, _ = run(chunks("It starts with -----BEGIN PRIVATE KEY-----, like\n" + PEM[:300], size))
    assert text_of(events) == "It starts with [PRIVATE_KEY_1]" and f.report.counts == {"private_key": 1}


# ---------------------------------------------------------------- JWTs in streams

def token(claims=60, signature=342):
    head, payload = (base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
                     for x in ({"alg": "RS256"}, {"sub": "jane", "roles": ["admin"] * claims}))
    return f"{head}.{payload}" + (f".{'s' * signature}" if signature else "")


@pytest.mark.parametrize("size", [1, 5, 64, 5000])
@pytest.mark.parametrize("signature", [0, 342])
def test_long_jwt_is_held_until_it_ends(size, signature):
    events, f, _ = run(chunks(f"t: {token(signature=signature)}, then a@b.io", size))
    assert text_of(events) == "t: [JWT_1], then [EMAIL_1]"
    assert f.report.counts == {"jwt": 1, "email": 1}


def test_jwt_cut_off_in_its_payload_is_redacted():
    events, _, _ = run(chunks("t: " + token(signature=0)[:-50], 16))
    assert text_of(events) == "t: [JWT_1]"


@pytest.mark.parametrize("text", ["eyJhbGciOiJIUzI1NiJ9", "it starts with eyJ and " + "goes on " * 40,
                                  "eyJ" + "a" * 900 + " is no token", "eyJhbGciOi.eyJzdWIi. " + "x " * 200])
def test_other_text_that_starts_like_a_jwt_passes(text):
    events, f, _ = run(chunks(text, 7))
    assert text_of(events) == text and not f.report.counts


def test_jwt_longer_than_the_hold_limit_never_leaks(monkeypatch):
    monkeypatch.setattr(output_filter, "_HOLD_MAX", 2_000)
    events, f, _ = run(chunks(f"t: {token(1000)} then a@b.io", 4))
    assert text_of(events) == "t: [JWT_1] then [EMAIL_1]" and f.report.counts == {"jwt": 1, "email": 1}


@pytest.mark.parametrize("action", ["flag", "off"])
def test_nothing_is_dropped_past_the_hold_limit_unless_secrets_are_redacted(monkeypatch, action):
    monkeypatch.setattr(output_filter, "_HOLD_MAX", 2_000)
    for secret in (token(1000), "-----BEGIN PRIVATE KEY-----\n" + "A" * 6000 + "\n-----END PRIVATE KEY-----"):
        text = f"t: {secret} then"
        events, f, _ = run(chunks(text, 50), policy=DirectionPolicy(secrets=action, pii="redact"))
        assert text_of(events) == text and bool(f.report.counts) == (action == "flag")


def test_open_jwt_is_cheap_to_hold():
    events, _, _ = assert_linear(lambda n: chunks(token(n), 4), lambda raw: run(raw, holdback=256), 750)
    assert text_of(events) == "[JWT_1]"


# ---------------------------------------------------------------- events that can't be read

@pytest.mark.parametrize("data,passed", [
    ('{"choices": [}', None), ("", None), ("[1]", None), ('{"choices": {}}', None), ('{"choices": [1]}', None),
    ('{"choices": [{"index": [], "delta": {}}]}', None), ('{"choices": [{"index": 0, "text": ["x"]}]}', None),
    ("[" * 100_000, None), ('{"n": ' + "9" * 5000 + "}", None),
    ('{"error": {"message": "out of memory"}}', {"error": {"message": "out of memory"}}),  # clients need to see it
    ('{"choices": [], "usage": {"total_tokens": 3}}', {"choices": [], "usage": {"total_tokens": 3}}),
    ('{"choices": "x", "choices": null}', {"choices": None}),
    ('{"choices": [{"index": 0, "delta": {"content": null, "role": "assistant"}}]}',
     {"choices": [{"index": 0, "delta": {"content": None, "role": "assistant"}}]}),
])
def test_unreadable_events_are_dropped_and_others_kept(data, passed):
    f = StreamFilter(REDACT, 64)
    out = f.process(f": note\nevent: x\ndata: {data}\n\n".encode())
    assert f.dropped == (passed is None)
    assert out == b"" if passed is None else (out.count(b"\n") == 2 and json.loads(out[6:]) == passed)


# ---------------------------------------------------------------- strings outside the text fields

def answer(**message):
    return {"id": "chatcmpl-1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok", **message}}]}


@pytest.mark.parametrize("body", [
    {}, {"choices": None}, {"choices": {}}, {"choices": [None]}, {"choices": [{}]}, {"choices": [{"text": None}]},
    {"choices": [{"message": {}}]}, {"choices": [{"message": {"role": "assistant"}}]}, {"choices": [{"text": ["x"]}]},
    {"choices": [{"message": {"content": {}}}]}, {"choices": [{"message": {"content": "x", "reasoning": 1}}]},
    {"choices": [{"text": "fine"}, {"message": "x"}]},
])
def test_an_answer_of_another_shape_is_unreadable(body):
    with pytest.raises(Unreadable):
        inspect_response(body, REDACT)


@pytest.mark.parametrize("body", [
    {"choices": []}, {"choices": [{"text": ""}]}, answer(content=None), answer(content=None, reasoning="x"),
    {"choices": [{"message": {"role": "assistant", "tool_calls": [{"function": {"name": "f", "arguments": '{"to": "a@b.io"}'}}]}}]},
])
def test_a_normal_answer_stays_as_it_is(body):
    before = json.dumps(body)
    assert inspect_response(body, REDACT).log_fields() == {} and json.dumps(body) == before


@pytest.mark.parametrize("hidden", ["\u200b", "\u00ad", "\u2060"])
@pytest.mark.parametrize("field", ["content", "reasoning_content", "refusal", "notes"])
def test_a_value_with_characters_not_shown_takes_its_whole_text_with_it(hidden, field):
    body = answer(**{field: f"it is {AWS[:8]}{hidden}{AWS[8:]} ok, or a@b.io"})
    report = inspect_response(body, REDACT)
    assert body["choices"][0]["message"][field] == "[AWS_ACCESS_KEY_1]"
    assert report.counts == {"aws_access_key": 1, "email": 1}
    body = {"object": "text_completion", "choices": [{"index": 0, "text": f"a@{hidden}b.io"}]}
    inspect_response(body, REDACT)
    assert body["choices"][0]["text"] == "[EMAIL_1]"


def test_a_value_with_characters_not_shown_blocks_or_is_only_counted():
    body = answer(content=f"it is {AWS[:8]}\u200b{AWS[8:]} ok", reasoning_content="hm")
    report = inspect_response(body, BLOCK_SECRETS)
    assert report.blocked and body["choices"][0]["finish_reason"] == "content_filter"
    assert body["choices"][0]["message"]["content"] == body["choices"][0]["message"]["reasoning_content"] == ""
    body = answer(content=(text := f"it is {AWS[:8]}\u200b{AWS[8:]} ok"))
    report = inspect_response(body, DirectionPolicy(secrets="flag", pii="redact"))
    assert body["choices"][0]["message"]["content"] == text and report.log_fields()["output_actions"] == {"secrets": "flag"}


@pytest.mark.parametrize("text", [
    "\U0001f469\u200d\U0001f4bb\u2764\ufe0f Steps 1\ufe0f\u20e3 2\ufe0f\u20e3 3\ufe0f\u20e3 4\ufe0f\u20e3, order 123456",
    "Donau\u00addampf\u00adschiff, \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 12345",
])
def test_ordinary_text_with_characters_not_shown_stays_as_it_is(text):
    body = answer(content=text)
    assert inspect_response(body, REDACT).log_fields() == {} and body["choices"][0]["message"]["content"] == text


def test_an_answer_full_of_characters_not_shown_stays_linear():
    for piece in ("1\u200b", "a\u00ad@", "eyJ\u2060", "AKIA\u200b", "4111\u200b "):
        assert_linear(lambda n: answer(content=piece * (n // len(piece))), lambda b: inspect_response(b, REDACT), 25_000)


def test_other_fields_share_the_numbering_and_ids_keep_their_digits():
    body = answer(content="a@b.io", refusal="c@d.io", notes=[{"a@b.io": "x a@b.io"}])
    body["id"] = "chatcmpl-9876543210"  # shaped like a phone number, as one in 600 random ids is
    report = inspect_response(body, REDACT)
    assert body["choices"][0]["message"] == {"role": "assistant", "content": "[EMAIL_1]", "refusal": "[EMAIL_2]",
                                             "notes": [{"[EMAIL_1]": "x [EMAIL_1]"}]}
    assert body["id"] == "chatcmpl-9876543210" and report.counts == {"email": 4}


def test_a_secret_in_another_field_is_removed_if_secrets_are_blocked():
    body = answer(notes=f"key {AWS}")
    assert inspect_response(body, BLOCK_SECRETS).log_fields()["output_blocked"] and body["choices"][0]["message"]["notes"] == ""


def test_other_fields_of_a_stream():
    f, phone = StreamFilter(REDACT, 64), "chatcmpl-9876543210"
    event = {"id": phone, "choices": [{"index": 0, "delta": {"content": "x" * 100}, "text": f"k {AWS}", "note": phone}]}
    for _ in range(2):  # the id is known to hold a number the second time; the note is still checked
        out = f.process(b"data: " + json.dumps(event).encode() + b"\n\n")
        got = json.loads(out[6:])
        assert got["id"] == phone and got["choices"][0]["text"] == "k [AWS_ACCESS_KEY_1]"
        assert got["choices"][0]["note"] == "chatcmpl-[PHONE_1]"


def test_deep_answers_are_withheld_not_a_500(client, upstream):
    for raw in (b'{"choices": [], "x": ' + b"[" * n + b"]" * n + b"}" for n in (900, 5_000, 200_000)):
        upstream.raw_reply = raw
        r = client.post(CHAT, headers=H, json={"model": "small", "messages": []})
        assert r.status_code in (200, 502) and "internal_error" not in r.text


@pytest.mark.parametrize("values,n", [(lambda n: ["a"] * n, 50_000), (lambda n: [f"{i:06}" for i in range(n)], 25_000)], ids=["same", "different"])
def test_many_strings_in_an_answer_stay_linear(values, n):
    assert_linear(lambda n: answer(x=values(n)), lambda body: inspect_response(body, REDACT), n)


def test_usage_in_a_last_event_without_a_blank_line_is_read():
    tap = _UsageTap(stream=True, strip_usage_chunk=True, output_filter=StreamFilter(REDACT, 64))
    assert tap.feed(b'data: {"choices": [], "usage": {"total_tokens": 7}}') + tap.finish() == b"" and tap.total == 7


def test_dropped_events_are_in_the_access_log_only_if_there_are_any(client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    for data, n in ((b"data: {}\n\ndata: {\n\n", 1), (b"data: {}\n\n", None)):
        upstream.raw_reply = data
        r = client.post(CHAT, headers=H, json={"model": "small", "stream": True, "messages": []})
        assert r.status_code == 200 and log_entry(caplog).get("output_events_dropped") == n


# ---------------------------------------------------------------- through the gateway

def log_entry(caplog):
    return json.loads(caplog.records[-1].getMessage())


def test_gateway_redacts_non_streamed_reply(client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    upstream.reply = "Your card 4111 1111 1111 1111 is on file."
    r = client.post(CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "messages": [{"role": "user", "content": "x"}]})
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "Your card [CARD_NUMBER_1] is on file."
    e = log_entry(caplog)
    assert e["output_findings"] == {"card_number": 1} and e["tokens_charged"] == USAGE["total_tokens"]


def test_gateway_redacts_streamed_reply(client, upstream):
    upstream.reply, upstream.chunk = "The key is " + AWS + ", rotate it.", 2
    with client.stream("POST", CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "stream": True,
                                                      "messages": [{"role": "user", "content": "x"}]}) as r:
        raw = b"".join(r.iter_bytes())
    assert AWS.encode() not in raw and b"[AWS_ACCESS_KEY_1]" in raw and raw.rstrip().endswith(b"[DONE]")


def test_gateway_tenant_output_block(make_client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    c = make_client(make_cfg(inspection={"output": {"secrets": "block"}}))
    upstream.reply = f"export AWS_ACCESS_KEY_ID={AWS}"
    r = c.post(CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "messages": [{"role": "user", "content": "x"}]})
    assert r.status_code == 200 and r.json()["choices"][0]["finish_reason"] == "content_filter"
    assert AWS not in r.text and log_entry(caplog)["output_blocked"] is True


@pytest.mark.parametrize("extra", [{"logprobs": True}, {"logprobs": True, "top_logprobs": 3}])
def test_logprobs_rejected_while_output_inspection_on(client, upstream, extra):
    r = client.post(CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", **extra,
                                           "messages": [{"role": "user", "content": "x"}]})
    assert r.status_code == 400 and r.json()["error"]["code"] == "logprobs_not_supported"
    assert upstream.requests == []


def test_logprobs_allowed_when_output_inspection_off(make_client, upstream):
    c = make_client(make_cfg(inspection={"output": {"secrets": "off", "pii": "off"}}))
    r = c.post("/v1/completions", headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "prompt": "x", "logprobs": 0})
    assert r.status_code == 200


def test_non_json_reply_fails_closed(client, upstream, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    upstream.raw_reply = b"<html>proxy page with a@b.io</html>"
    r = client.post(CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "messages": [{"role": "user", "content": "x"}]})
    assert r.status_code == 502 and r.json()["error"]["code"] == "output_uninspectable" and "a@b.io" not in r.text
    assert log_entry(caplog)["detail"] == "not_json"


def test_output_off_passes_bytes_through_unchanged(make_client, upstream):
    c = make_client(make_cfg(inspection={"output": {"secrets": "off", "pii": "off"}}))
    upstream.reply = "mail a@b.io"
    r = c.post(CHAT, headers=H, json={"model": "Qwen/Qwen3-8B-FP8", "messages": [{"role": "user", "content": "x"}]})
    assert r.json()["choices"][0]["message"]["content"] == "mail a@b.io"


def test_open_private_key_is_cheap_to_hold():
    """Regression: rescanning a held key on every chunk took ~1.6 s of event-loop time per 16 KB stream."""
    import time
    t = time.perf_counter()
    events, _, raw = run(chunks("-----BEGIN PRIVATE KEY-----\n" + "A" * 16_000, 4, finish=False), holdback=256)
    assert time.perf_counter() - t < 0.5 and b"AAAA" not in raw


def test_key_longer_than_hold_limit_never_leaks(monkeypatch):
    """Regression: past the hold limit the held part was redacted but the rest of the key streamed out."""
    import gateway.output_filter as of
    monkeypatch.setattr(of, "_HOLD_MAX", 2_000)
    reply = "k: -----BEGIN PRIVATE KEY-----\n" + "A" * 6_000 + "\n-----END PRIVATE KEY----- then a@b.io"
    events, _, raw = run(chunks(reply, 4), holdback=64)
    assert b"AAAA" not in raw
    assert text_of(events) == "k: [PRIVATE_KEY_1] then [EMAIL_1]"


def test_a_tenant_can_have_its_own_holdback(make_client, upstream):
    """Nothing but its own streams changes, and out of range is refused."""
    raw = make_cfg().model_dump()
    raw["tenants"][0]["inspection"] = {"stream_holdback_chars": 64}
    c = make_client(GatewayConfig.model_validate(raw))
    upstream.reply, upstream.chunk = "word " * 200, 5
    held = {}
    for key in (KEY_A, KEY_B):
        r = c.post(CHAT, json={"model": "small", "messages": [{"role": "user", "content": "hi"}], "stream": True},
                   headers={"authorization": f"Bearer {key}"})
        texts = [json.loads(x[6:])["choices"][0]["delta"].get("content", "") for x in r.text.split("\n") if x.startswith("data: {")]
        assert "".join(texts) == upstream.reply
        held[key] = len(texts[-1])  # what was still held back when the stream ended comes in one piece
    assert held == {KEY_A: 64, KEY_B: 256}
    for size in (31, 4097):
        raw["tenants"][0]["inspection"] = {"stream_holdback_chars": size}
        with pytest.raises(ValueError):
            GatewayConfig.model_validate(raw)
