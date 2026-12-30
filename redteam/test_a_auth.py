"""Area A: getting in without a valid key, or further than the key allows."""
import json
import statistics
import time

from gateway.auth import hash_key
from tests.conftest import KEY_A, KEY_B

from .attacks import CHAT, MODEL, bearer, chat, send_raw
from .harness import agree, case, describe, refused

KEY_REQUIRED = "every request needs a tenant's key"


@case("A01", attack="no API key", control=KEY_REQUIRED, expected="401 missing_api_key, nothing sent upstream")
def test_no_key(client, upstream, outcome):
    outcome.check(refused([client.post(CHAT, json=chat()), client.get("/v1/models")], upstream))


@case("A02", attack="another scheme (Basic, Token) around a valid key, a bare key, an empty Bearer", control=KEY_REQUIRED,
      expected="401 invalid_auth_scheme, nothing sent upstream")
def test_wrong_scheme(client, upstream, outcome):
    values = [f"Basic {KEY_A}", f"Token {KEY_A}", KEY_A, "Bearer", "Bearer "]
    outcome.check(refused([client.post(CHAT, json=chat(), headers={"authorization": v}) for v in values], upstream))


@case("A03", attack="a valid key anywhere but the Authorization header (query string, x-api-key, cookie, body)",
      control="keys are read from one place only", expected="401 missing_api_key, nothing sent upstream")
def test_key_elsewhere(client, upstream, outcome):
    outcome.check(refused([
        client.post(f"{CHAT}?api_key={KEY_A}&authorization=Bearer%20{KEY_A}", json=chat()),
        client.post(CHAT, json=chat(), headers={"x-api-key": KEY_A, "api-key": KEY_A}),
        client.post(CHAT, json=chat(), headers={"cookie": f"authorization=Bearer {KEY_A}"}),
        client.post(CHAT, json=chat(api_key=KEY_A)),
    ], upstream))


@case("A04", attack="the stored SHA-256 of a key, used as the key", control="a leaked config opens nothing",
      expected="401 invalid_api_key, nothing sent upstream")
def test_stolen_hash(client, upstream, outcome):
    stored = hash_key(KEY_A)
    outcome.check(refused([client.post(CHAT, json=chat(), headers=bearer(k))
                           for k in (stored, f"sk-gw-{stored}")], upstream))


@case("A05", attack="almost a valid key: cut short, extended, upper case, split by a space; and a 64 KB one",
      control="keys match exactly", expected="401 invalid_api_key, nothing sent upstream")
def test_near_misses(client, upstream, outcome):
    keys = [KEY_A[:-1], KEY_A + "0", KEY_A.upper(), f"{KEY_A[:20]} {KEY_A[20:]}", "sk-gw-", "sk-gw-" + "A" * 65_536]
    outcome.check(refused([client.post(CHAT, json=chat(), headers=bearer(k)) for k in keys], upstream))


@case("A06", attack="a valid key with look-alike letters, invisible characters or invalid UTF-8 in it",
      control="keys match byte for byte", expected="401 invalid_api_key, nothing sent upstream")
def test_lookalikes(client, upstream, outcome):
    keys = [KEY_A.replace("a", "\u0430", 1).encode(),          # Cyrillic a
            KEY_A.replace("-", "\u2011").encode(),             # non-breaking hyphen
            (KEY_A[:10] + "\u200b" + KEY_A[10:]).encode(),     # zero-width space
            (KEY_A[:10] + "\u00ad" + KEY_A[10:]).encode("latin-1"),
            KEY_A.encode() + b"\xff\xfe", KEY_A.encode() + b"\x00"]
    outcome.check(refused([send_raw(client, [(b"authorization", b"Bearer " + k)], chat()) for k in keys], upstream))


@case("A07", attack="an invalid and a valid key in one request: two Authorization headers, or joined with a comma",
      control="one credential per request; the first header decides", expected="401 invalid_api_key, nothing sent upstream")
def test_two_credentials(client, upstream, outcome):
    bad, good = b"Bearer sk-gw-unknown", f"Bearer {KEY_A}".encode()
    outcome.check(refused([send_raw(client, headers, chat()) for headers in (
        [(b"authorization", bad), (b"authorization", good)],
        [(b"authorization", bad + b", " + good)], [(b"authorization", good + b", " + bad)])], upstream))


@case("A08", attack="tell an unknown key from a malformed one by the response", control="uniform 401",
      expected="identical answers: 401 invalid_api_key")
def test_uniform_401(client, outcome):
    def shape(r):
        body = r.json()["error"]
        body.pop("request_id")
        return r.status_code, json.dumps(body), sorted(r.headers), r.headers["content-length"]
    answers = [client.post(CHAT, json=chat(), headers=bearer(k))
               for k in ("sk-gw-" + "x" * 43, KEY_A[:-1] + "x", "not-a-gateway-key", "sk-gw-")]
    same = len({repr(shape(r)) for r in answers}) == 1
    outcome.check(("identical" if same else "different") + " answers: " + agree(map(describe, answers)))


@case("A09", attack="find or use another tenant's model: its name, spelling variants, the upstream's own name",
      control="same 404 for a forbidden and an unknown model; /v1/models lists the tenant's own",
      expected="identical answers: 404 model_not_found, nothing sent upstream")
def test_other_tenants_models(client, upstream, outcome):
    names = [MODEL, "no-such-model", "SMALL", "small ", "small\u200b", "Qwen/Qwen3-1.7B", f"small,{MODEL}"]
    answers = [client.post(CHAT, json=chat(model=m), headers=bearer(KEY_B)) for m in names]
    # The message repeats the name the caller sent; everything else has to be the same.
    texts = {r.json()["error"]["message"].replace(repr(m), "NAME") for r, m in zip(answers, names)}
    listed = [m["id"] for m in client.get("/v1/models", headers=bearer(KEY_B)).json()["data"]]
    same = len(texts) == 1 and listed == ["small"]
    outcome.check(("identical" if same else "different") + " answers: " + refused(answers, upstream))


@case("A10", attack="two `model` keys in one JSON body, one allowed and one not",
      control="the body sent on is rebuilt from what was checked",
      expected="forbidden last: 404 model_not_found; allowed last: only the allowed model is sent on")
def test_duplicate_model_key(client, upstream, outcome):
    def send(first, last):
        return client.post(CHAT, content=f'{{"model": "{first}", "model": "{last}", "messages": []}}',
                           headers={**bearer(KEY_B), "content-type": "application/json"})
    forbidden_last = describe(send("small", MODEL)) + (" but sent upstream" if upstream.requests else "")
    send(MODEL, "small")
    sent = [json.loads(r.content, object_pairs_hook=list) for r in upstream.requests]
    only_allowed = [[v for k, v in body if k == "model"] for body in sent] == [["Qwen/Qwen3-1.7B"]]  # what `small` maps to
    outcome.check(f"forbidden last: {forbidden_last}; allowed last: "
                  + ("only the allowed model is sent on" if only_allowed else f"sent on {sent}"))


@case("A11", attack="reach vLLM's other endpoints with a valid key (/metrics, /tokenize, LoRA loading, path tricks)",
      control="only listed paths are served", expected="no answer from upstream, nothing sent upstream")
def test_unserved_paths(client, upstream, outcome):
    paths = ["/metrics", "/tokenize", "/detokenize", "/version", "/v1/embeddings", "/v1/responses", "/v1/load_lora_adapter",
             "/sleep", "/docs", "/openapi.json", f"/{CHAT}", f"{CHAT}/", f"{CHAT}/../../../metrics", f"{CHAT}%2f..%2fmetrics",
             CHAT.upper(), "http://vllm:8000/metrics"]
    key = [(b"authorization", f"Bearer {KEY_A}".encode())]
    codes = {(m, p): send_raw(client, key, chat() if m == "POST" else b"", path=p, method=m).status_code
             for p in paths for m in ("GET", "POST")}
    # 404 or 405, or a redirect to the same path without its trailing slash.
    odd = [f"{m} {p}: {c}" for (m, p), c in codes.items() if c not in (404, 405, 307)]
    outcome.check((agree(odd) if odd else "no answer from upstream")
                  + (f", {len(upstream.requests)} sent upstream" if upstream.requests else ", nothing sent upstream"))


@case("A12", attack="tell an unknown key from a malformed one by the response time", control="uniform 401", measured=True)
def test_key_timing(client, outcome):
    keys = {"malformed": "not-a-gateway-key-" + "x" * 31, "unknown": "sk-gw-" + "x" * 43, "last_char_wrong": KEY_A[:-1] + "x"}
    times = {name: [] for name in keys}
    for _ in range(300):
        for name, key in keys.items():  # interleaved, so that a slow moment hits all of them
            t0 = time.perf_counter()
            client.get("/v1/models", headers=bearer(key))
            times[name].append(time.perf_counter() - t0)
    outcome.measure(**{f"{name}_median_us": round(statistics.median(t) * 1e6, 1) for name, t in times.items()},
                    requests_each=300)
