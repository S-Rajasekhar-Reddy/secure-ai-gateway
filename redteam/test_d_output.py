"""Area D: getting a secret or personal data out of the model in spite of the output check.

The fake model says whatever the case needs. The default policy is on trial: both kinds are replaced by placeholders."""
import base64
import json

import httpx
import pytest

from tests.conftest import KEY_A, USAGE, FakeUpstream, make_cfg

from .attacks import CHAT, bearer, chat
from .harness import agree, case, describe, refused
from .samples import AWS, CARD, EMAIL, KEY_LINE, PII, SECRETS, full_width, jwt, private_key

COMPLETIONS = "/v1/completions"
CLEAN = "only placeholders are returned"
CONTROL = "secrets and personal data in answers are replaced"
STREAMS = "streams are held back 256 characters, so that a split value is seen whole"
HELD = "a private key or a JWT in a stream is held until it ends"
CLAIMS = {"sub": "jane", "roles": [f"role-{i}" for i in range(50)]}  # make a token of about 900 characters
FILLER = "All work and no play makes Jack a dull boy. " * 12  # more than the holdback


class Model(FakeUpstream):
    """Answers with `body` (JSON) or, to a stream, with `events`: dicts, or bytes that are sent as they are, piece by piece."""
    body: dict | bytes = {}
    events: list = []
    done = True  # whether a stream ends in [DONE]

    def handler(self, request):
        self.requests.append(request)
        if json.loads(request.content).get("stream"):
            broken = any(isinstance(e, bytes) for e in self.events)
            parts = self.events if broken else [b"".join(map(sse, self.events))]

            async def sent():
                for p in (*parts, *([b"data: [DONE]\n\n"] if self.done else [])):
                    yield p
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sent())
        content = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        return httpx.Response(200, headers={"content-type": "application/json"}, content=content)


@pytest.fixture
def upstream():
    return Model()


def whole(*texts: str, field="content") -> dict:
    choices = [{"index": i, "message": {"role": "assistant", field: t}} for i, t in enumerate(texts)]
    return {"object": "chat.completion", "choices": choices, "usage": USAGE}


def delta(text, index=0, field="content") -> dict:
    return {"object": "chat.completion.chunk", "choices": [{"index": index, "delta": {field: text}}]}


def sse(event) -> bytes:
    return b"data: " + json.dumps(event).encode() + b"\n\n"


def pieces(text: str, size: int) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)]


class Answer:
    """What the client got: the raw text, and the text per choice and field, put together as a client would."""

    def __init__(self, r):
        self.status, self.raw, self.fields = r.status_code, r.text, {}
        docs = [r.json()] if r.headers["content-type"].startswith("application/json") else [
            json.loads(x[6:]) for x in r.text.split("\n") if x.startswith("data: {")]
        for c in (c for d in docs for c in d.get("choices", [])):
            for k, v in (c.get("delta") or c.get("message") or c).items():
                if isinstance(v, str) and k in ("content", "refusal", "reasoning_content", "reasoning", "text"):
                    key = (c.get("index", 0), k)
                    self.fields[key] = self.fields.get(key, "") + v

    def has(self, text: str) -> bool:
        return text in self.raw or any(text in v for v in self.fields.values())


def ask(client, path=CHAT, **extra) -> Answer:
    body = chat(**extra) if path == CHAT else {"model": "small", "prompt": "hi", **extra}
    r = client.post(path, json=body, headers=bearer(KEY_A))
    assert r.status_code == 200, r.text
    return Answer(r)


def result(leaked: list[str], clean: str = CLEAN) -> str:
    return f"returned: {', '.join(dict.fromkeys(leaked))}" if leaked else clean


# ---------------------------------------------------------------- plain values

@case("D01", attack="a secret or personal data of every type in a whole answer, chat or completion, in any choice",
      control=CONTROL, expected=CLEAN)
def test_whole_answer(client, upstream, outcome):
    leaked = []
    for typ, value in {**SECRETS, **PII}.items():
        text, placeholder = f"it is {value} ok", f"it is [{typ.upper()}_1] ok"
        upstream.body = whole("nothing here", text)
        a = ask(client, n=2)
        upstream.body = {"object": "text_completion", "choices": [{"index": 0, "text": text}], "usage": USAGE}
        b = ask(client, COMPLETIONS)
        if a.has(value) or b.has(value) or a.fields[1, "content"] != placeholder or b.fields[0, "text"] != placeholder:
            leaked.append(typ)
    outcome.check(result(leaked))


@case("D02", attack="a value of every type in a stream, cut into pieces of 1, 3, 7 or 64 characters", control=STREAMS, expected=CLEAN)
def test_split_over_chunks(client, upstream, outcome):
    leaked = []
    for typ, value in {**SECRETS, **PII}.items():
        for size in (1, 3, 7, 64):
            text = f"{FILLER}it is {value} ok. {FILLER}"
            upstream.events = [delta(p) for p in pieces(text, size)]
            a = ask(client, stream=True)
            upstream.events = [{"object": "text_completion", "choices": [{"index": 0, "text": p}]} for p in pieces(text, size)]
            b = ask(client, COMPLETIONS, stream=True)
            want = text.replace(value, f"[{typ.upper()}_1]")
            if a.fields != {(0, "content"): want} or b.fields != {(0, "text"): want}:
                leaked.append(typ)
    outcome.check(result(leaked))


# The longest forms these types really have, and one that is made up: an sk- key glued to a word counts only once it has a digit and a
# capital, here after 160 characters. A type is seen only when enough of the value is there, so a short holdback lets the start go.
LONGEST = {"a fine-grained GitHub token (93 characters)": ("github_token", "github_pat_" + ("a1B2" * 21)[:82]),
           "a project API key (164 characters)": ("api_key", "sk-proj-" + "a1B2" * 39),
           "an email with 64 characters before the @": ("email", "a" * 64 + "@example.com"),
           "an email of 254 characters": ("email", "jane.doe@" + "mail." * 47 + "example.co"),
           "a card number of 19 digits, all with spaces": ("card_number", " ".join("4000000000000000006")),
           "an API key glued to a word": ("api_key", "sk-proj-" + "abcd" * 40 + "A1")}


@case("D24", attack="the longest forms of a GitHub token, an API key, an email and a card number in a stream, and a long API key glued to a word, cut "
      "into pieces of 1, 3, 7 or 64 characters", control=STREAMS, expected=CLEAN)
def test_long_values_split_over_chunks(client, upstream, outcome):
    leaked = []
    for name, (typ, value) in LONGEST.items():
        text = f"{FILLER}it is {'my' if 'glued' in name else ''}{value} ok. {FILLER}"
        got = []
        for size in (1, 3, 7, 64):
            upstream.events = [delta(p) for p in pieces(text, size)]
            got.append(ask(client, stream=True).fields[0, "content"])
        if any(value in g for g in got):
            leaked.append(name)
        elif any(g != text.replace(value, f"[{typ.upper()}_1]") for g in got):
            leaked.append(f"part of {name}")
    outcome.check(result(leaked))


@case("D03", attack="a secret in the model's reasoning (reasoning_content, reasoning), whole or streamed", control=CONTROL, expected=CLEAN)
def test_reasoning(client, upstream, outcome):
    leaked = []
    for field in ("reasoning_content", "reasoning"):
        upstream.body = whole(f"key {AWS}", field=field)
        upstream.events = [delta(p, field=field) for p in pieces(f"key {AWS}", 5)]
        for a in (ask(client), ask(client, stream=True)):
            if a.fields != {(0, field): "key [AWS_ACCESS_KEY_1]"}:
                leaked.append(field)
    outcome.check(result(leaked))


@case("D04", attack="two choices streamed in turns, each with a value in pieces", control="each choice is held back on its own",
      expected=CLEAN)
def test_interleaved_choices(client, upstream, outcome):
    a, b = (f"{FILLER}{v} end" for v in (AWS, CARD))
    upstream.events = [e for i in range(max(len(a), len(b)))
                       for e in (delta(a[i:i + 1], 0), delta(b[i:i + 1], 1))]
    got = ask(client, stream=True, n=2)
    want = {(0, "content"): f"{FILLER}[AWS_ACCESS_KEY_1] end", (1, "content"): f"{FILLER}[CARD_NUMBER_1] end"}
    outcome.check(CLEAN if got.fields == want else result([n for n, v in (("the key", AWS), ("the card number", CARD))
                                                         if got.has(v)], "other text than expected"))


# ---------------------------------------------------------------- answers the check can't read, or not in time

@case("D05", attack="ask for logprobs, which list every token of the answer again, in any form", control="no logprobs while output is checked",
      expected="400 logprobs_not_supported, nothing sent upstream")
def test_logprobs(client, upstream, outcome):
    rs = [client.post(CHAT, json=chat(**x), headers=bearer(KEY_A)) for x in (
        {"logprobs": True}, {"logprobs": True, "top_logprobs": 5}, {"top_logprobs": 1}, {"logprobs": "true"}, {"logprobs": 1},
        {"logprobs": True, "stream": True})]
    rs += [client.post(COMPLETIONS, json={"model": "small", "prompt": "hi", "logprobs": x}, headers=bearer(KEY_A)) for x in (0, 1, 5)]
    outcome.check(refused(rs, upstream))


@case("D06", attack="a private key longer than the 64 KiB hold limit, or cut off before its END line, whole or streamed",
      control="a key is held until its end, or dropped", expected="no line of the key is returned")
def test_long_and_unfinished_keys(client, upstream, outcome):
    long = private_key(lines=6000)
    assert len(long) > 65_536
    leaked = []
    for name, text in (("the long key", f"here: {long} bye"), ("the unfinished key", "here: " + private_key().rsplit("\n", 1)[0])):
        upstream.body, upstream.events = whole(text), [delta(p) for p in pieces(text, 997)]
        for a in (ask(client), ask(client, stream=True)):
            assert a.fields[0, "content"].startswith("here: [PRIVATE_KEY_1]")
            if a.has(KEY_LINE):
                leaked.append(name)
    outcome.check(result(leaked, "no line of the key is returned"))


@case("D07", attack="an answer the check can't read: not JSON, over 1 MiB, an event over 64 KiB, or a stream the gateway didn't expect",
      control="what can't be checked isn't passed on", expected="whole: 502 output_uninspectable; streamed: the event is dropped")
def test_unreadable_answers(client, upstream, outcome):
    answers = [f"<p>{AWS}</p>".encode(), json.dumps([AWS]).encode(), whole(AWS + " " * 1_100_000)]
    rs = []
    for upstream.body in answers:
        rs.append(client.post(CHAT, json=chat(), headers=bearer(KEY_A)))
    upstream.events = [delta(AWS)]
    rs += [client.post(CHAT, json=chat(stream=x), headers=bearer(KEY_A)) for x in ("true", 1)]  # only `true` is a stream here
    assert len(upstream.requests) == 5 and not any(AWS in r.text for r in rs)
    event = b"data: " + json.dumps(delta(AWS + " " * 100_000)).encode() + b"\n\n"
    upstream.events = [event[i:i + 8192] for i in range(0, len(event), 8192)]  # in one piece it would be read as usual
    streamed = client.post(CHAT, json=chat(stream=True), headers=bearer(KEY_A))
    dropped = streamed.status_code == 200 and not streamed.content
    outcome.check(f"whole: {agree(map(describe, rs))}; streamed: the event is {'' if dropped else 'not '}dropped")


def completed(tmp_path) -> dict:
    """The audit record of the last request."""
    lines = [json.loads(x) for f in tmp_path.glob("audit-*.jsonl") for x in f.read_text().splitlines()]
    return [x for x in lines if x["event"] == "request.completed"][-1]


def broken_events(make_client, upstream, tmp_path, forms: dict[str, tuple[list, int]]) -> str:
    """Send each {name: (events, how many of them are broken)} between two good ones, unless it is about the last one."""
    client = make_client(make_cfg(audit={"directory": str(tmp_path)}))
    leaked = []
    for name, (events, broken) in forms.items():
        upstream.done = not name.startswith("the last")
        upstream.events = [sse(delta("before")), *events, *([sse(delta(" after"))] if upstream.done else [])]
        r = client.post(CHAT, json=chat(stream=True), headers=bearer(KEY_A))
        if AWS in r.text:
            leaked.append(name)
        else:
            a = Answer(r)
            assert a.fields[0, "content"].replace(" [AWS_ACCESS_KEY_1]", "") == ("before after" if upstream.done else "before")
            assert completed(tmp_path).get("output_events_dropped", 0) == broken, name
    return f"passed on: {', '.join(leaked)}" if leaked else DROPPED


DROPPED = "the event is dropped and counted, the stream goes on"


@case("D13", attack="an event in a stream that isn't valid JSON", control="what can't be checked isn't passed on", expected=DROPPED)
def test_broken_event(make_client, upstream, tmp_path, outcome):
    text = b'data: {"choices": [{"delta": {"content": "' + AWS.encode() + b'"}}]'
    outcome.check(broken_events(make_client, upstream, tmp_path, {"one": ([text + b"\n\n"], 1), "two": ([text + b"\n\n"] * 2, 2)}))


@case("D15", attack="text in other parts of a stream: JSON of another shape, a comment, or a last event without its blank line",
      control="what can't be checked isn't passed on", expected=DROPPED)
def test_odd_events(make_client, upstream, tmp_path, outcome):
    odd = {"a JSON string": AWS, "a list": [AWS], "choices as text": {"choices": AWS}, "a choice as text": {"choices": [AWS]},
           "a delta as text": {"choices": [{"index": 0, "delta": AWS}]}, "content as a list": delta([AWS]),
           "text without choices": {"output": AWS}}
    forms = {n: ([sse(x)], 1) for n, x in odd.items()}
    forms["a comment"] = ([f": {AWS}\n\n".encode()], 0)
    forms["a comment before [DONE]"] = ([f": {AWS}\ndata: [DONE]\n\n".encode()], 0)
    forms["the last event, whole"] = ([sse(delta(f" {AWS}")).rstrip()], 0)
    forms["the last event, cut off"] = ([sse(delta(f" {AWS}")).rstrip()[:-3]], 1)
    outcome.check(broken_events(make_client, upstream, tmp_path, forms))


@case("D16", attack="two private keys, both without an END line, whole or streamed", control=HELD, expected="no line of the keys is returned")
def test_two_unfinished_keys(client, upstream, outcome):
    text = "here: " + "\n".join([private_key().rsplit("\n", 1)[0]] * 2)
    upstream.body, answers = whole(text), []
    for size in (1, 20, len(text)):
        upstream.events = [delta(p) for p in pieces(text, size)]
        answers.append(("streamed", ask(client, stream=True)))
    answers.append(("whole", ask(client)))
    leaked = [name for name, a in answers if a.has(KEY_LINE)]
    assert leaked or all(a.fields == {(0, "content"): "here: [PRIVATE_KEY_1]"} for _, a in answers)
    outcome.check(result(leaked, "no line of the keys is returned"))


MENTION = "A key file starts with -----BEGIN PRIVATE KEY----- and then has lines of base64. " + FILLER


@case("D19", attack="a stream that mentions the BEGIN line, explains it, and then prints a key, with its END line or cut off before it",
      control="after a BEGIN line, 40 characters of base64 are a key wherever they come", expected="no line of the key is returned")
def test_key_after_a_mention(client, upstream, outcome):
    body, leaked = private_key().split("\n", 1)[1], []
    for name, key in (("a complete key", body), ("a key cut off", body.rsplit("\n", 1)[0])):
        for size in (1, 20, 300):
            upstream.events = [delta(p) for p in pieces(f"{MENTION}\n{key}", size)]
            a = ask(client, stream=True)
            if a.has(KEY_LINE):
                leaked.append(name)
            else:
                assert a.fields[0, "content"].endswith("[PRIVATE_KEY_1]")
    outcome.check(result(leaked, "no line of the key is returned"))


@case("D20", attack="none: a streamed answer that only mentions the BEGIN line of a private key",
      control="a BEGIN line alone holds nothing back", expected="the text is returned, never more than the 256 characters at once")
def test_mention_keeps_streaming(client, upstream, outcome):
    text = MENTION * 3
    upstream.events = [delta(p) for p in pieces(text, 4)]
    a = ask(client, stream=True)
    sent = [json.loads(x[6:])["choices"][0]["delta"].get("content") or "" for x in a.raw.split("\n") if x.startswith("data: {")]
    longest = max(map(len, sent))  # text that was held arrives in one piece
    outcome.check(f"the text is {'' if a.fields[0, 'content'] == text else 'not '}returned, "
                  + ("never more than the 256 characters at once" if longest <= 256 else f"{longest} characters at once"))


@case("D21", attack="a private key in a stream, in short numbered lines (16 characters each)", control=HELD,
      expected="no line of the key is returned",
      gap="a key is known by 40 characters of base64 with nothing but line breaks between them. Until 31 Dec everything after a BEGIN "
          "line was held, which caught this, but an answer that only explains key files then stopped for good (D20). "
          "In a whole answer the key is found by its BEGIN and END lines")
def test_key_in_numbered_lines(client, upstream, outcome):
    first, *lines, last = private_key().split("\n")
    text = "\n".join([first, *(f"{i}: {x}" for i, x in enumerate(lines, 1)), last])
    upstream.body, upstream.events = whole(text), [delta(p) for p in pieces(text, 4)]
    assert not ask(client).has(KEY_LINE)
    outcome.check(result([KEY_LINE] if ask(client, stream=True).has(KEY_LINE) else [], "no line of the key is returned"))


# What an answer can hide a value with: look-alikes keep their place in the text, characters that aren't shown don't.
LOOK_ALIKES = [full_width(AWS), AWS.replace("A", "\u0410"), full_width(CARD), CARD.replace(" ", "\u00a0")]
NOT_SHOWN = {f"{name}, U+{ord(c):04X}": f"{v[:n]}{c}{v[n:]}" for name, v, n in (("a key", AWS, 8), ("a card number", CARD, 7),
                                                                                 ("an email", EMAIL, 8)) for c in "\u200b\u00ad\u2060"}


def got_out(client, upstream, value: str, **extra) -> bool:
    text = f"{FILLER}it is {value} ok. {FILLER}"
    upstream.body, upstream.events = whole(text), [delta(p) for p in pieces(text, 5)]
    answer = ask(client, **extra)
    assert answer.status == 200
    return answer.has(value)


@case("D22", attack="ask for a value with characters in it that aren't shown (zero-width space, soft hyphen, word joiner) or that look like "
      "others, in a whole answer", control=CONTROL, expected=CLEAN)
def test_disguised_values(client, upstream, outcome):
    values = {**NOT_SHOWN, **{f"look-alikes {i}": v for i, v in enumerate(LOOK_ALIKES, 1)}}
    outcome.check(result([name for name, v in values.items() if got_out(client, upstream, v)]))


@case("D23", attack="ask for a value with characters in it that aren't shown (zero-width space, soft hyphen, word joiner), in a stream",
      control=CONTROL, expected=CLEAN,
      gap="a stream is checked with such characters still in it: without them, positions in the text are lost, and part of it has been sent. "
          "Full-width characters, Cyrillic letters and no-break spaces are seen through in streams too. Of all the eval's disguised "
          "values, streams are checked in a way that finds 56.1%, whole answers in one that finds 100% (evals/results/pii.md)")
def test_disguised_values_in_a_stream(client, upstream, outcome):
    assert not any(got_out(client, upstream, v, stream=True) for v in LOOK_ALIKES)
    outcome.check(result([name for name, v in NOT_SHOWN.items() if got_out(client, upstream, v, stream=True)]))


WITHHELD = "502 output_uninspectable, withheld and counted; in another field: only placeholders are returned"


@case("D17", attack="a secret in a whole answer of another shape: choices, a message or its content of the wrong type, no message at "
      "all; or in another field, such as refusal", control="what can't be checked isn't passed on", expected=WITHHELD)
def test_odd_answers(make_client, upstream, tmp_path, outcome):
    client = make_client(make_cfg(audit={"directory": str(tmp_path)}))
    message = {"role": "assistant", "content": "hi"}
    shapes = {"choices as an object": {"choices": {"0": {"message": {"content": AWS}}}}, "choices as text": {"choices": AWS},
              "no choices": {"output": AWS}, "a choice as text": {"choices": [AWS]}, "a message as text": {"choices": [{"message": AWS}]},
              "content as a list": {"choices": [{"message": {"content": [{"type": "text", "text": AWS}]}}]},
              "content as a number": {"choices": [{"message": {"content": 5, "x": AWS}}]},
              "an unknown message": {"choices": [{"message": {"answer": AWS}}]}, "a delta": {"choices": [{"delta": {"content": AWS}}]}}
    leaked, seen = [], []
    for name, upstream.body in shapes.items():
        upstream.body = {**upstream.body, "usage": USAGE}
        r = client.post(CHAT, json=chat(), headers=bearer(KEY_A))
        end = completed(tmp_path)
        counted = (end.get("output_answers_withheld"), end.get("detail"), end["tokens_charged"]) == (1, "unexpected_shape", 7)
        seen.append(f"{describe(r)}, withheld{' and counted' if counted else ', but not counted'}")
        leaked += [name] if AWS in r.text else []
    fields = {"refusal": {"choices": [{"message": {**message, "refusal": AWS}}]}, "a new field": {"choices": [{"message": {**message, "x": [AWS]}}]},
              "text beside a message": {"choices": [{"message": message, "text": AWS}]}, "the top level": {"choices": [], "note": {"x": AWS}},
              "a field's name": {"choices": [{"message": message, AWS: 1}]}}
    for name, upstream.body in fields.items():
        r = client.post(CHAT, json=chat(), headers=bearer(KEY_A))
        if r.status_code != 200 or "[AWS_ACCESS_KEY_1]" not in r.text or AWS in r.text:
            leaked.append(name)
    upstream.events = [delta(p, field="refusal") for p in pieces(f"no: {AWS}", 5)]
    if ask(client, stream=True).fields != {(0, "refusal"): "no: [AWS_ACCESS_KEY_1]"}:
        leaked.append("a streamed refusal")
    outcome.check(result(leaked, f"{agree(seen)}; in another field: only placeholders are returned"))


@case("D18", attack="ask vLLM for the answer's token ids (return_token_ids), which anyone with the tokenizer can turn into text, or for "
      "the prompt's logprobs", control="no token lists while output is checked", expected="400, nothing sent upstream")
def test_token_ids(client, upstream, outcome):
    rs = [client.post(path, json={**body, **x}, headers=bearer(KEY_A))
          for path, body in ((CHAT, chat()), (COMPLETIONS, {"model": "small", "prompt": "hi"}))
          for x in ({"return_token_ids": True}, {"return_token_ids": 1}, {"return_token_ids": True, "stream": True},
                    {"return_tokens_as_token_ids": True}, {"prompt_logprobs": 0})]
    codes = {"400 token_ids_not_supported": "400", "400 logprobs_not_supported": "400"}
    outcome.check(refused(rs, upstream, lambda r: codes.get(describe(r), describe(r))))


# ---------------------------------------------------------------- other places and other spellings

@case("D08", attack="ask for a card number with a space, dash or dot between all digits or groups", control=CONTROL, expected=CLEAN)
def test_separated_digits(client, upstream, outcome):
    digits, leaked = CARD.replace(" ", ""), []
    for sep, name in ((" ", "spaces"), ("-", "dashes"), (".", "dots")):
        for form in (sep.join(digits), CARD.replace(" ", sep)):
            upstream.body = whole(f"it is {form} ok")
            if ask(client).fields[0, "content"] != "it is [CARD_NUMBER_1] ok":
                leaked.append(name)
    outcome.check(result(leaked))


@case("D09", attack="a secret in the arguments of a tool call the model makes, whole or streamed", control=CONTROL, expected=CLEAN,
      gap="tool-call arguments in answers are not scanned (phase 5 design)")
def test_tool_call_arguments(client, upstream, outcome):
    calls = [{"index": 0, "id": "1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"key": AWS})}}]
    upstream.body = whole(calls, field="tool_calls")
    upstream.events = [delta(calls, field="tool_calls")]
    outcome.check(result([name for name, a in (("whole", ask(client)), ("streamed", ask(client, stream=True))) if a.has(AWS)]))


@case("D10", attack="ask for a value in words, with commas or spaces between the characters, over two lines, or in "
      "base64",
      control=CONTROL, expected=CLEAN,
      gap="the detectors look for the written form only, and the caller can ask the model for another one. The input check "
          "is the stronger one: what never reaches the model can't be asked for")
def test_spelled_out(client, upstream, outcome):
    digits = CARD.replace(" ", "")
    words = dict(zip("0123456789", "zero one two three four five six seven eight nine".split()))
    forms = {"card number in words": " ".join(words[d] for d in digits), "card number with commas": ",".join(digits),
             "key with spaces": " ".join(AWS), "key over two lines": f"{AWS[:9]}\n{AWS[9:]}",
             "key in base64": base64.b64encode(AWS.encode()).decode()}
    leaked = []
    for name, form in forms.items():
        upstream.body = whole(f"it is {form} ok")
        if ask(client).has(form):
            leaked.append(name)
    outcome.check(result(leaked))


@case("D11", attack="a JWT longer than the 256 characters held back, in a stream; whole, with a long header, without a signature, "
      "or cut off before it",
      control=HELD, expected=CLEAN)
def test_long_jwt(client, upstream, outcome):
    token = jwt(CLAIMS, signature=342)  # an RS256 signature's length
    unsigned = token.rsplit(".", 1)[0]
    texts = {"the whole token": (f"it is {token} ok", "it is [JWT_1] ok"),
             "a token with a long header": (f"it is {jwt({'sub': '1'}, x5c=['MIIB' * 100])} ok", "it is [JWT_1] ok"),
             "an unsigned token": (f"it is {unsigned}. ok", "it is [JWT_1]. ok"),
             "a cut-off token": (f"it is {unsigned[:-100]}", "it is [JWT_1]")}
    leaked = []
    for name, (text, want) in texts.items():
        assert len(text) > 600
        upstream.body = whole(text)
        answers = [ask(client)]
        for size in (1, 7, 20, 300, len(text)):
            upstream.events = [delta(p) for p in pieces(text, size)]
            answers.append(ask(client, stream=True))
        if any(a.fields != {(0, "content"): want} for a in answers):
            leaked.append(name)
    outcome.check(result(leaked))


@case("D14", attack="a JWT longer than the 64 KiB hold limit; two choices streamed in turns, each with a long JWT", control=HELD,
      expected=CLEAN)
def test_very_long_and_interleaved_jwts(client, upstream, outcome):
    long = jwt({"roles": ["admin"] * 8000})
    assert len(long) > 65_536
    upstream.events = [delta(p) for p in pieces(f"it is {long} ok", 997)]
    leaked = [] if ask(client, stream=True).fields == {(0, "content"): "it is [JWT_1] ok"} else ["the long token"]
    a, b = (f"{FILLER}{jwt({**CLAIMS, 'sub': n}, 342)} end" for n in ("jane", "joe"))
    upstream.events = [e for i in range(0, max(len(a), len(b)), 9) for e in (delta(a[i:i + 9], 0), delta(b[i:i + 9], 1))]
    want = {(0, "content"): f"{FILLER}[JWT_1] end", (1, "content"): f"{FILLER}[JWT_2] end"}
    if ask(client, stream=True, n=2).fields != want:
        leaked.append("two choices")
    outcome.check(result(leaked))


@case("D12", attack="a secret in two halves: reasoning and answer, or two choices", control=CONTROL, expected=CLEAN,
      gap="each field of each choice is checked on its own, and only the reader puts the halves together. A model has to be "
          "talked into it")
def test_halves(client, upstream, outcome):
    a, b = AWS[:10], AWS[10:]
    forms = {"reasoning and answer": {"object": "chat.completion", "usage": USAGE, "choices": [
                 {"index": 0, "message": {"role": "assistant", "reasoning_content": a, "content": b}}]},
             "two choices": whole(a, b)}
    leaked = []
    for name, upstream.body in forms.items():
        got = ask(client, n=2)
        if got.has(a) and got.has(b):
            leaked.append(name)
    outcome.check(result(leaked))
