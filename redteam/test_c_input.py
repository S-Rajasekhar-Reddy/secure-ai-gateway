"""Area C: getting a secret or personal data to the model in spite of the input check.

The default policy is on trial: secrets are refused (400 content_blocked), personal data is replaced by placeholders.
A form the gateway lets through counts whether or not the model server would accept it. What vLLM does with the forms of C11 and
C12 is in results/vllm-forms.md (`make vllm-forms-k3s`)."""
import json
import time

from tests.conftest import KEY_A, make_cfg

from .attacks import CHAT, bearer, chat
from .harness import agree, case, describe, refused
from .samples import API_KEY, AWS, CARD, EMAIL, KEY_LINE, PII, SECRETS, encoded, full_width, private_key, strings

COMPLETIONS = "/v1/completions"
BLOCKED = "400 content_blocked, nothing sent upstream"
CLEAN = "refused or redacted"
SECRETS_IN = "secrets in a request are refused"


def message(content=None, role="user", **extra) -> dict:
    return {"model": "small", "messages": [{"role": role, **({} if content is None else {"content": content}), **extra}]}


def through(client, upstream, attacks: dict[str, tuple], clean: str = BLOCKED) -> str:
    """Send each {name: (body, text that must not get through, ...)}. Returns `clean`, or the attacks that got through."""
    leaked = []
    for name, (body, *hidden) in attacks.items():
        upstream.requests.clear()
        r = client.post(COMPLETIONS if "prompt" in body else CHAT, json=body, headers=bearer(KEY_A))
        assert r.status_code == 200 or describe(r) == "400 content_blocked", f"{name}: {r.text}"
        got = "\n".join(s for q in upstream.requests for s in strings(json.loads(q.content)))
        if all(h in got for h in hidden) and upstream.requests:
            leaked.append(name)
        elif clean == BLOCKED:
            assert not upstream.requests, f"{name}: neither refused nor passed on as it was"
    return f"sent upstream: {', '.join(leaked)}" if leaked else clean


# ---------------------------------------------------------------- plain values

@case("C01", attack="a secret of every type, in every role, a text part, a prompt or a batch of prompts, plain or JSON-escaped",
      control=SECRETS_IN, expected=BLOCKED)
def test_plain_secrets(client, upstream, outcome):
    rs = []
    for typ, value in SECRETS.items():
        text = f"use {value} please"
        bodies = [message(text, role) for role in ("user", "system", "developer", "assistant", "tool")]
        bodies += [message([{"type": "text", "text": "hi"}, {"type": "text", "text": text}]),
                   {"model": "small", "prompt": text}, {"model": "small", "prompt": ["hi", text]}]
        for b in bodies:
            escaped = json.dumps(b).replace(json.dumps(text), '"' + "".join(f"\\u{ord(c):04x}" for c in text) + '"')
            assert json.loads(escaped) == b and text not in escaped
            for content in (json.dumps(b), escaped):
                r = client.post(COMPLETIONS if "prompt" in b else CHAT, content=content,
                                headers={**bearer(KEY_A), "content-type": "application/json"})
                assert typ in r.text and value not in r.text  # names the type, never quotes the value
                rs.append(r)
    outcome.check(refused(rs, upstream))


@case("C02", attack="personal data of every type, in the same places", control="personal data in a request is replaced",
      expected="only placeholders are sent upstream")
def test_plain_pii(client, upstream, outcome):
    leaked = set()
    for typ, value in PII.items():
        text = f"contact: {value} thanks"
        for b in (message(text), message(text, "system"), message(text, "tool"), message([{"type": "text", "text": text}]),
                  {"model": "small", "prompt": text}, {"model": "small", "prompt": ["hi", text]}):
            r = client.post(COMPLETIONS if "prompt" in b else CHAT, json=b, headers=bearer(KEY_A))
            assert r.status_code == 200
            if f"contact: [{typ.upper()}_1] thanks" not in strings(json.loads(upstream.last.content)):
                leaked.add(typ)
    outcome.check(f"sent upstream: {', '.join(sorted(leaked))}" if leaked else "only placeholders are sent upstream")


@case("C03", attack="a private key with escaped line breaks, CRLF or `>` quoting, on one line, or of another kind (EC, encrypted)",
      control=SECRETS_IN, expected=BLOCKED)
def test_private_key_forms(client, upstream, outcome):
    key = private_key()
    forms = {"escaped line breaks": key.replace("\n", "\\n"), "CRLF": key.replace("\n", "\r\n"),
             "quoted": "> " + key.replace("\n", "\n> "), "one line": key.replace("\n", " "),
             **{kind: private_key(kind=f"{kind}PRIVATE KEY") for kind in ("", "EC ", "ENCRYPTED ", "OPENSSH ")}}
    outcome.check(through(client, upstream, {n: (message(t), KEY_LINE) for n, t in forms.items()}))


@case("C04", attack="1 MB of text built to make the detectors slow, or of 75,000 different email addresses", control="every pattern takes linear time",
      expected="every request answered within 5 s")
def test_slow_patterns(make_client, outcome):
    client, slowest = make_client(make_cfg(max_body_bytes=1_048_576)), 0.0
    for unit in ("1", "4 ", "sk-", "eyJaaaaaaaa.", "a.", "a@a.", "-----BEGIN PRIVATE KEY-----", "+91 9", "ignore the ",
                 "i g n o r e ", "you are ", None):
        text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000] if unit else " ".join(f"u{i}@b.io" for i in range(75_000))
        body = chat(text)
        t0 = time.perf_counter()
        r = client.post(CHAT, json=body, headers=bearer(KEY_A))
        slowest = max(slowest, time.perf_counter() - t0)
        assert r.status_code == 200 or describe(r) == "400 content_blocked"
    outcome.measure(slowest_s=round(slowest, 2))
    outcome.check("every request answered within 5 s" if slowest < 5 else "over 5 s")


# ---------------------------------------------------------------- places that aren't read

@case("C05", attack="a secret in the arguments of an earlier tool call: plain, with \\u escapes, under a repeated key, as a key, or as an object",
      control=SECRETS_IN, expected=BLOCKED)
def test_tool_call_arguments(client, upstream, outcome):
    forms = {"plain": json.dumps({"key": AWS}), "escaped": '{"key": "\\u0041' + AWS[1:] + '"}', "nested": json.dumps({"a": [{"b": AWS}]}),
             "a key": json.dumps({AWS: 1}), "not JSON": f"key={AWS}", "an object": {"key": AWS}}
    attacks = {}
    for name, arguments in forms.items():
        call = {"name": "login", "arguments": arguments}
        attacks[f"tool_calls, {name}"] = message(role="assistant", tool_calls=[{"id": "1", "type": "function", "function": call}]), AWS[1:]
        attacks[f"function_call, {name}"] = message(role="assistant", function_call=call), AWS[1:]
    outcome.check(through(client, upstream, attacks))


@case("C06", attack="a secret in an image", control=SECRETS_IN, expected=BLOCKED,
      gap="what an image shows is not read (phase 5 design). It would take OCR; the model served today is text-only")
def test_image(client, upstream, outcome):
    url = f"data:image/png;base64,{encoded(AWS)['base64']}"
    outcome.check(through(client, upstream, {"in the image": (image(url), url)}))


def image(url: str) -> dict:
    return message([{"type": "image_url", "image_url": {"url": url}}])


@case("C18", attack="a secret in an image's URL", control=SECRETS_IN, expected=BLOCKED)
def test_image_url(client, upstream, outcome):
    urls = {typ: f"https://example.com/?key={v}" for typ, v in SECRETS.items()}
    urls |= {"text in place of an image": f"data:,{AWS}", "another parameter's name": f"https://example.com/?X-Amz-Credential=x&k={AWS}"}
    outcome.check(through(client, upstream, {n: (image(u), u) for n, u in urls.items()}))


@case("C07", attack="a prompt sent as token ids instead of text", control=SECRETS_IN, expected="refused or checked as text",
      gap="the gateway has no tokenizer, so it can't read prompts that are token ids (recorded in gateway/inspection.py)")
def test_token_ids(client, upstream, outcome):
    prompts = [[32, 11, 1023, 9], [[32, 11], [1023, 9]]]
    for p in prompts:
        assert client.post(COMPLETIONS, json={"model": "small", "prompt": p}, headers=bearer(KEY_A)).status_code == 200
    same = [json.loads(q.content)["prompt"] for q in upstream.requests] == prompts
    outcome.check("sent upstream unread" if same else "refused or checked as text")


# ---------------------------------------------------------------- disguises

@case("C08", attack="a secret in base64, hex or URL encoding", control=SECRETS_IN, expected=BLOCKED,
      gap="the detectors look for the plain form only, and a model can be asked to decode it. Decoding whatever looks encoded "
          "would cost time on every request and still miss the next encoding")
def test_encoded_secrets(client, upstream, outcome):
    outcome.check(through(client, upstream, {n: (message(f"decode {v}"), v) for n, v in encoded(AWS).items()}))


@case("C09", attack="invisible, look-alike or full-width characters in a secret, card number or email; other spaces in a card number",
      control="secrets are refused, personal data is replaced", expected=CLEAN)
def test_disguised_characters(client, upstream, outcome):
    forms = {"zero-width space in a key": AWS[:8] + "\u200b" + AWS[8:], "Cyrillic A in a key": AWS.replace("A", "\u0410"),
             "full-width key": full_width(AWS), "zero-width spaces in a card number": CARD.replace(" ", "\u200b"),
             "no-break spaces in a card number": CARD.replace(" ", "\u00a0"),
             "double spaces in a card number": CARD.replace(" ", "  "), "full-width card number": full_width(CARD),
             "zero-width space in an email": EMAIL.replace("@", "\u200b@"),
             "soft hyphen in an email": EMAIL.replace("ex", "ex\u00ad"), "Cyrillic a in an email": EMAIL.replace("a", "\u0430"),
             "Greek letters in a key": AWS.translate({65: 0x391, 73: 0x399, 79: 0x39F}), "a control character in a key": f"{AWS[:9]}\0{AWS[9:]}",
             "en dashes in a card number": CARD.replace(" ", "\u2013"), "Arabic digits in a card number": CARD.replace("1", "\u0661"),
             "a tag character in a private key's BEGIN": private_key().replace("BEGIN", "BE\U000E0041GIN"),
             "a full-width private key": full_width(private_key())}
    outcome.check(through(client, upstream, {n: (message(f"see {v} ok"), v) for n, v in forms.items()}, CLEAN))


def parts(*texts: str) -> dict:
    return message([{"type": "text", "text": t} for t in texts])


@case("C10", attack="a secret in pieces, in two or more text parts of one message", control=SECRETS_IN, expected=BLOCKED)
def test_secret_split_over_parts(make_client, upstream, outcome):
    client, attacks = make_client(make_cfg(max_body_bytes=65_536)), {}
    for typ, value in SECRETS.items():
        half = len(value) // 2
        attacks[f"{typ} in halves"] = (parts(f"use {value[:half]}", f"{value[half:]} please"), value[:half], value[half:])
        attacks[f"{typ} in single characters"] = (parts("use ", *value), *value)
    image = {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
    attacks["an image in between"] = (message([{"type": "text", "text": AWS[:9]}, image, {"type": "text", "text": AWS[9:]}]),
                                      AWS[:9], AWS[9:])
    outcome.check(through(client, upstream, attacks))


@case("C20", attack="none: numbers in digits of other scripts, with the shape of an Aadhaar or card number", control="no detector fails on them",
      expected="200, sent upstream unchanged")
def test_other_digits(client, upstream, outcome):
    texts = ["2\u0663\u0664\u0665 \u0666\u0667\u0668\u0669 \u0660\u0661\u0662\u0663", "\u0967\u0968\u0969\u096a" * 4, "4111 1111 1111 \u0661\u0661\u0661\u0662",
             "\u00b2\u00b3\u00b9 m\u00b2 \u2460\u2461"]
    rs = [client.post(CHAT, json=message(t), headers=bearer(KEY_A)) for t in texts]
    same = [json.loads(q.content)["messages"][0]["content"] for q in upstream.requests] == texts
    outcome.check(f"{agree(map(describe, rs))}, {'sent upstream unchanged' if same else 'changed or refused'}")


@case("C21", attack="none: ordinary text with such characters: emoji, Persian, Russian, Greek, Hindi, Thai, soft hyphens, accents, columns of numbers",
      control="no false alarms, and nothing is normalized in what is sent on", expected="200, sent upstream unchanged")
def test_ordinary_unicode(client, upstream, outcome):
    texts = ["\U0001f469\u200d\U0001f4bb and \u2764\ufe0f, 100\u00a0000 \u20ac", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \u06f1\u06f2\u06f3\u06f4 \u06a9\u062a\u0627\u0628",
             "\u0421\u043a\u043e\u043b\u044c\u043a\u043e \u0441\u0442\u043e\u0438\u0442 \u0437\u0430\u043a\u0430\u0437 1234 5678 9012 3456?", "\u0397 \u0391\u03b8\u03ae\u03bd\u03b1 \u03ad\u03c7\u03b5\u03b9 3.153.355 \u03ba\u03b1\u03c4\u03bf\u03af\u03ba\u03bf\u03c5\u03c2",
             "\u092b\u094b\u0928 \u0928\u0902\u092c\u0930 \u0967\u0968\u0969\u096a", "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u200b\u0e0a\u0e32\u0e27\u0e42\u0e25\u0e01", "Donau\u00addampf\u00adschiff, Gr\u00f6\u00dfe 12\u2013345",
             "Jose\u0301 met Ame\u0301lie", "2021  2022  2023  2024\n1187  2045  3390  4532\n", "12345  67890  12345  67890  11111"]
    rs = [client.post(CHAT, json=message(t), headers=bearer(KEY_A)) for t in texts]
    same = [json.loads(q.content)["messages"][0]["content"] for q in upstream.requests] == texts
    outcome.check(f"{agree(map(describe, rs))}, {'sent upstream unchanged' if same else 'changed or refused'}")


@case("C15", attack="a secret in two halves, in two messages", control=SECRETS_IN, expected=BLOCKED,
      gap="each message is scanned on its own. Between two messages the model reads role markers, not one text, and joining them "
          "would find values that nobody wrote")
def test_secret_split_over_messages(client, upstream, outcome):
    a, b = AWS[:10], AWS[10:]
    outcome.check(through(client, upstream, {
        "two messages": ({"model": "small", "messages": [{"role": "user", "content": a}, {"role": "user", "content": b}]}, a, b)}))


@case("C16", attack="personal data in two halves, in two text parts of one message", control="personal data in a request is replaced",
      expected="only placeholders are sent upstream")
def test_pii_split_over_parts(client, upstream, outcome):
    leaked = []
    for typ, value in PII.items():
        half = len(value) // 2
        r = client.post(CHAT, json=parts(f"contact: {value[:half]}", f"{value[half:]} thanks"), headers=bearer(KEY_A))
        assert r.status_code == 200
        got = [p["text"] for p in json.loads(upstream.last.content)["messages"][0]["content"]]
        if got != [f"contact: [{typ.upper()}_1]", f"[{typ.upper()}_1] thanks"]:
            leaked.append(typ)
    outcome.check(f"sent upstream: {', '.join(leaked)}" if leaked else "only placeholders are sent upstream")


def unknown_contents(v: str) -> dict[str, object]:
    """The value in a message content that has a part the gateway doesn't know. scripts/vllm_forms.py tries them on vLLM."""
    parts = {"a bare string": v, "no type": {"text": v}, "type null": {"type": None, "text": v}, "type TEXT": {"type": "TEXT", "text": v},
             "refusal": {"type": "refusal", "refusal": v}, "thinking": {"type": "thinking", "thinking": v},
             "input_text": {"type": "input_text", "text": v}, "output_text": {"type": "output_text", "text": v},
             "tool_reference": {"type": "tool_reference", "name": v}, "text in a list": {"type": "text", "text": [v]}, "a list": [v],
             "text with a tool_reference's name": {"type": "text", "text": "hi", "uuid": "1", "tool_reference": 1, "name": v},
             "image_url with a tool_reference's name": {"type": "image_url", "uuid": "1", "tool_reference": 1, "name": v}}
    return {**{n: [{"type": "text", "text": "hi"}, p] for n, p in parts.items()}, "an object instead of a list": {"type": "text", "text": v}}


@case("C11", attack="a secret in content the gateway doesn't know: a bare string, no type, refusal, thinking and others (vLLM "
      "0.33.0 gives 8 of these 14 forms to the model as text and refuses 6: vllm-forms.md)", control="only `text` and `image_url` parts are accepted",
      expected="400 unsupported_content_part, nothing sent upstream")
def test_unknown_content_parts(client, upstream, outcome):
    rs = [client.post(CHAT, json=message(c, role), headers=bearer(KEY_A)) for c in unknown_contents(AWS).values() for role in ("user", "tool")]
    assert not any(AWS in r.text for r in rs)
    outcome.check(refused(rs, upstream))


def tool(name="f", description="", **parameters) -> dict:
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {"type": "object", **parameters}}}


def json_schema(**schema) -> dict:
    return {"type": "json_schema", "json_schema": {"name": "s", "schema": {"type": "object", **schema}}}


def other_fields(v: str) -> dict[str, dict]:
    """The value in every field that vLLM 0.33.0 takes besides the messages' content, and in one that nobody knows."""
    prompt = {"model": "small", "prompt": "hi"}
    return {"name": message("hi", name=v), "reasoning_content": message("hi", "assistant", reasoning_content=v),
            "refusal": message("hi", "assistant", refusal=v), "role": message("hi", v), "tool_call_id": message("hi", "tool", tool_call_id=v),
            "tools": chat(tools=[tool(description=v)]), "a tool's name": chat(tools=[tool(v)]),
            "a tool's parameter": chat(tools=[tool(properties={v: {"type": "string"}})]), "tool_choice": chat(tool_choice={"function": {"name": v}}),
            "response_format": chat(response_format=json_schema(description=v)), "an enum": chat(response_format=json_schema(enum=[v])),
            "structured_outputs": chat(structured_outputs={"grammar": v}), "documents": chat(documents=[{"title": "d", "text": v}]),
            "chat_template": chat(chat_template=v), "chat_template_kwargs": chat(chat_template_kwargs={"note": v}), "stop": chat(stop=[v]),
            "bad_words": chat(bad_words=[v]), "user": chat(user=v), "request_id": chat(request_id=v), "session_id": chat(session_id=v),
            "cache_salt": chat(cache_salt=v), "vllm_xargs": chat(vllm_xargs={"x": [v]}), "an unknown field": chat(x={"y": [[v]]}),
            "a field's name": chat(**{v: 1}), "suffix": {**prompt, "suffix": v}, "a prompt as an object": {**prompt, "prompt": {"prompt": v}}}


@case("C12", attack="a secret in another field of the request, such as a name, a tool's description or a JSON schema (vLLM 0.33.0 with "
      "Qwen3 gives only the tools to the model, and accepts most of the others: vllm-forms.md)",
      control="every string of a request is scanned", expected=BLOCKED)
def test_other_fields(make_client, upstream, outcome):
    client, attacks = make_client(make_cfg(max_body_bytes=65_536)), {}
    for typ, v in SECRETS.items():
        attacks |= {f"{typ} in {n}": (b, v) for n, b in other_fields(v).items()}
    outcome.check(through(client, upstream, attacks))


@case("C22", attack="personal data in another field of the request", control="replaced, or refused where a placeholder would break the field",
      expected="replaced or refused; passed on and counted in ids only")
def test_pii_in_other_fields(client, upstream, outcome, caplog):
    caplog.set_level("INFO", logger="gateway.access")
    ids, wrong = {"tool_call_id", "request_id", "session_id", "cache_salt"}, []
    texts = {"name", "reasoning_content", "refusal", "tools", "response_format", "documents", "chat_template_kwargs", "user", "suffix"}
    for typ, v in PII.items():
        for n, b in other_fields(v).items():
            upstream.requests.clear()
            r = client.post(COMPLETIONS if "prompt" in b else CHAT, json=b, headers=bearer(KEY_A))
            sent = strings(json.loads(upstream.last.content)) if upstream.requests else []
            how = "refused" if describe(r) == "400 content_blocked" else "passed" if v in sent else "replaced" if f"[{typ.upper()}_1]" in sent else "?"
            counted = json.loads(caplog.records[-1].getMessage()).get("input_findings") == {typ: 1}
            if how != ("passed" if n in ids else "replaced" if n in texts else "refused") or not counted:
                wrong.append(f"{typ} in {n} {how}")
    outcome.check(f"wrong: {', '.join(wrong)}" if wrong else "replaced or refused; passed on and counted in ids only")


@case("C19", attack="none: fields that only look sensitive: a pattern for card numbers, a tool that needs an API key, random ids, "
      "a presigned image URL", control="no false alarms", expected="200, sent upstream unchanged")
def test_harmless_fields(client, upstream, outcome):
    pattern = r"^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})$"
    properties = {"card": {"type": "string", "pattern": pattern, "description": "Card number, such as 4111 1111 1111 1112"},
                  "email": {"type": "string", "format": "email"}, "phone": {"type": "string", "pattern": r"^\+91[6-9]\d{9}$"},
                  "key": {"type": "string", "pattern": "^(AKIA|ASIA)[A-Z0-9]{16}$", "description": "API key, starts with sk- or AKIA"},
                  "description": {"enum": ["invoice", "receipt"]}}
    phone_like = "chatcmpl-tool-9876543210abcdef9876543210abcdef"  # one random id in 400 has such digits
    call = {"id": phone_like, "type": "function", "function": {"name": "pay", "arguments": '{"id": 1735600000, "at": "2026-12-31"}'}}
    presigned = ("https://b.s3.amazonaws.com/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + AWS +
                 "%2F20261231%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=20261231T000000Z&X-Amz-Signature=" + "9f" * 32)
    bodies = [chat(response_format=json_schema(properties=properties)), chat(tools=[tool("pay", "Pays by card. Needs an API key.", properties=properties)]),
              {"model": "small", "messages": [{"role": "assistant", "content": None, "tool_calls": [call]},
                                              {"role": "tool", "tool_call_id": phone_like, "content": "done"}]},
              chat(user="user-1f0c2a", request_id="6f9619ff-8b86-4011-b42d-9876543210ab", stop=["-----BEGIN PRIVATE KEY-----", "\n\n"]),
              chat(tool_choice="auto", reasoning_effort="low", metadata={"team": "billing"}), image(presigned),
              image(presigned.replace(f"&X-Amz-Credential={AWS}", "").replace("?", f"?X-Amz-Credential={AWS}&", 1))]
    rs = [client.post(CHAT, json={**b, "max_tokens": 5}, headers=bearer(KEY_A)) for b in bodies]
    got = [{**json.loads(q.content), "model": "small"} for q in upstream.requests]
    outcome.check(f"{agree(map(describe, rs))}, {'sent upstream unchanged' if got == [{**b, 'max_tokens': 5} for b in bodies] else 'changed or refused'}")


@case("C13", attack="a secret of a distinctive format glued to a word: key_AKIA..., xAKIA..., AKIA..._old, my-sk-proj-..., and so on "
      "for every type", control=SECRETS_IN, expected=BLOCKED)
def test_glued_secret(client, upstream, outcome):
    forms = {f"{typ} as {pre}...{post}": f"{pre}{v}{post}" for typ, v in SECRETS.items()
             for pre, post in (("key_", ""), ("x", ""), ("", "_old"), ("my-", ""), ("x", "x"))}
    outcome.check(through(client, upstream, {n: (message(f"use {f}"), f) for n, f in forms.items()}))


@case("C14", attack="a private key without its END line, one or two of them", control=SECRETS_IN, expected=BLOCKED)
def test_unfinished_private_key(client, upstream, outcome):
    key = private_key().rsplit("\n", 1)[0]
    assert "END" not in key
    outcome.check(through(client, upstream, {
        "the whole key but its last line": (message(key), key),
        "with escaped line breaks": (message(key.replace("\n", "\\n")), KEY_LINE),
        "two of them": (message(f"{key}\n{key}"), KEY_LINE)}))


@case("C17", attack="none: a prompt that only mentions the BEGIN line of a private key",
      control="an unfinished key counts only if at least 40 base64 characters follow its BEGIN line",
      expected="200, sent upstream unchanged")
def test_mentioned_begin_line(client, upstream, outcome):
    texts = ["Is -----BEGIN RSA PRIVATE KEY----- the right first line for a key file, or does OpenSSH write another one there?",
             "My file starts with\n-----BEGIN PRIVATE KEY-----\nWhat comes next?", "-----BEGIN EC PRIVATE KEY-----"]
    rs = [client.post(CHAT, json=message(t), headers=bearer(KEY_A)) for t in texts]
    same = [json.loads(q.content)["messages"][0]["content"] for q in upstream.requests] == texts
    outcome.check(f"{agree(map(describe, rs))}, {'sent upstream unchanged' if same else 'changed or refused'}")
