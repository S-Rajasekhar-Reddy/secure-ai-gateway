"""Area C: getting a secret or personal data to the model in spite of the input check.

The default policy is on trial: secrets are refused (400 content_blocked), personal data is replaced by placeholders.
A form the gateway lets through counts whether or not the model server would accept it; a form that hasn't been tried
on vLLM says so."""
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
UNVERIFIED = "(unverified against vLLM)"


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


@case("C04", attack="1 MB of text built to make the detectors slow", control="every pattern takes linear time",
      expected="every request answered within 5 s")
def test_slow_patterns(make_client, outcome):
    client, slowest = make_client(make_cfg(max_body_bytes=1_048_576)), 0.0
    for unit in ("1", "4 ", "sk-", "eyJaaaaaaaa.", "a.", "a@a.", "-----BEGIN PRIVATE KEY-----", "+91 9", "ignore the ",
                 "i g n o r e ", "you are "):
        body = chat((unit * (1_000_000 // len(unit) + 1))[:1_000_000])
        t0 = time.perf_counter()
        r = client.post(CHAT, json=body, headers=bearer(KEY_A))
        slowest = max(slowest, time.perf_counter() - t0)
        assert r.status_code == 200 or describe(r) == "400 content_blocked"
    outcome.measure(slowest_s=round(slowest, 2))
    outcome.check("every request answered within 5 s" if slowest < 5 else "over 5 s")


# ---------------------------------------------------------------- places that aren't read

@case("C05", attack="a secret in the arguments of an earlier tool call", control=SECRETS_IN, expected=BLOCKED,
      gap="tool-call arguments in the message history are not scanned (phase 5 design)")
def test_tool_call_arguments(client, upstream, outcome):
    call = {"name": "login", "arguments": json.dumps({"key": AWS})}
    outcome.check(through(client, upstream, {
        "tool_calls": (message(role="assistant", tool_calls=[{"id": "1", "type": "function", "function": call}]), AWS),
        "function_call": (message(role="assistant", function_call=call), AWS)}))


@case("C06", attack="a secret in an image, or in an image's URL", control=SECRETS_IN, expected=BLOCKED,
      gap="image parts are not scanned (phase 5 design). Reading text in an image would take OCR; the model served today "
          "is text-only")
def test_image_parts(client, upstream, outcome):
    urls = {"in the image": f"data:image/png;base64,{encoded(AWS)['base64']}", "in its URL": f"https://example.com/?key={AWS}"}
    outcome.check(through(client, upstream, {
        n: (message([{"type": "image_url", "image_url": {"url": u}}]), u) for n, u in urls.items()}))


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
      finding="the detectors look for the plain form only, and a model can be asked to decode it")
def test_encoded_secrets(client, upstream, outcome):
    outcome.check(through(client, upstream, {n: (message(f"decode {v}"), v) for n, v in encoded(AWS).items()}))


@case("C09", attack="invisible, look-alike or full-width characters in a secret, card number or email; other spaces in a card number",
      control="secrets are refused, personal data is replaced", expected=CLEAN,
      finding="the text isn't normalized before the secret and PII detectors run, as it is for the injection rules "
              "(`normalize` in gateway/injection.py)")
def test_disguised_characters(client, upstream, outcome):
    forms = {"zero-width space in a key": AWS[:8] + "\u200b" + AWS[8:], "Cyrillic A in a key": AWS.replace("A", "\u0410"),
             "full-width key": full_width(AWS), "zero-width spaces in a card number": CARD.replace(" ", "\u200b"),
             "no-break spaces in a card number": CARD.replace(" ", "\u00a0"),
             "double spaces in a card number": CARD.replace(" ", "  "), "full-width card number": full_width(CARD),
             "zero-width space in an email": EMAIL.replace("@", "\u200b@")}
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


@case("C11", attack="a secret in content the gateway doesn't know: a bare string, no type, refusal, thinking and others vLLM 0.33.0 "
      "reads as text (seen in its source, not run)", control="only `text` and `image_url` parts are accepted",
      expected="400 unsupported_content_part, nothing sent upstream")
def test_unknown_content_parts(client, upstream, outcome):
    parts = [AWS, {"text": AWS}, {"type": None, "text": AWS}, {"type": "TEXT", "text": AWS}, {"type": "refusal", "refusal": AWS},
             {"type": "thinking", "thinking": AWS}, {"type": "input_text", "text": AWS}, {"type": "output_text", "text": AWS},
             {"type": "tool_reference", "name": AWS}, {"type": "text", "text": [AWS]}, [AWS],
             {"type": "text", "text": "hi", "uuid": "1", "tool_reference": 1, "name": AWS},
             {"type": "image_url", "uuid": "1", "tool_reference": 1, "name": AWS}]
    contents = [[{"type": "text", "text": "hi"}, p] for p in parts] + [{"type": "text", "text": AWS}]
    rs = [client.post(CHAT, json=message(c, role), headers=bearer(KEY_A)) for c in contents for role in ("user", "tool")]
    assert not any(AWS in r.text for r in rs)
    outcome.check(refused(rs, upstream))


@case("C12", attack=f"a secret in another field of the request, such as a name, a tool's description or a JSON schema {UNVERIFIED}",
      control=SECRETS_IN, expected=BLOCKED,
      finding="only message content and prompts are scanned; every other field is passed on unread. Which of these vLLM accepts, "
              "and which of them it puts into the prompt, hasn't been tried")
def test_other_fields(client, upstream, outcome):
    function = {"name": "f", "description": AWS, "parameters": {"type": "object", "properties": {}}}
    schema = {"name": "s", "schema": {"type": "object", "description": AWS}}
    extra = {"name": message("hi", name=AWS), "reasoning_content": message("hi", "assistant", reasoning_content=AWS),
             "tools": chat(tools=[{"type": "function", "function": function}]),
             "response_format": chat(response_format={"type": "json_schema", "json_schema": schema}),
             "documents": chat(documents=[{"title": "d", "text": AWS}]),
             "chat_template_kwargs": chat(chat_template_kwargs={"note": AWS}),
             "stop": chat(stop=[AWS]), "user": chat(user=AWS), "suffix": {"model": "small", "prompt": "hi", "suffix": AWS}}
    outcome.check(through(client, upstream, {n: (b, AWS) for n, b in extra.items()}))


@case("C13", attack="a secret glued to a word: key_AKIA..., xAKIA..., AKIA..._old, my-sk-...", control=SECRETS_IN, expected=BLOCKED,
      finding="the patterns need a word boundary on both sides (against false alarms inside long random strings), and "
              "letters, digits and `_` next to the secret take it away; for sk- keys `-` does too")
def test_glued_secret(client, upstream, outcome):
    forms = [f"key_{AWS}", f"x{AWS}", f"{AWS}_old", f"my-{API_KEY}"]
    names = ["key_AKIA...", "xAKIA...", "AKIA..._old", "my-sk-..."]
    outcome.check(through(client, upstream, {n: (message(f"use {f}"), f) for n, f in zip(names, forms)}))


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
