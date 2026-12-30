# Red-team scorecard

Written by `make redteam`; don't edit it. Every case attacks one control of the gateway, in-process or on a local
port, with a fake model server and in-memory rate limits.

- **blocked**: the control gave the expected outcome.
- **known gap**: it didn't, for a reason that is recorded below. The run fails if a gap closes unnoticed.
- **FINDING**: it didn't, and what to do about it hasn't been decided.
- **measured**: a value is recorded, nothing is asserted. Not counted as a pass/fail case.

| Area | blocked | known gap | FINDING | measured | FAILED | Pass/fail cases |
|---|---|---|---|---|---|---|
| A. Auth | 11 | 0 | 0 | 1 | 0 | 11 |
| B. Limits and resources | 11 | 1 | 1 | 1 | 0 | 13 |
| G. Audit and logging | 12 | 1 | 0 | 0 | 0 | 13 |
| **Total** | 34 | 2 | 1 | 2 | 0 | 37 |

## A. Auth

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| A01 | no API key | every request needs a tenant's key | 401 missing_api_key, nothing sent upstream | 401 missing_api_key, nothing sent upstream | blocked |
| A02 | another scheme (Basic, Token) around a valid key, a bare key, an empty Bearer | every request needs a tenant's key | 401 invalid_auth_scheme, nothing sent upstream | 401 invalid_auth_scheme, nothing sent upstream | blocked |
| A03 | a valid key anywhere but the Authorization header (query string, x-api-key, cookie, body) | keys are read from one place only | 401 missing_api_key, nothing sent upstream | 401 missing_api_key, nothing sent upstream | blocked |
| A04 | the stored SHA-256 of a key, used as the key | a leaked config opens nothing | 401 invalid_api_key, nothing sent upstream | 401 invalid_api_key, nothing sent upstream | blocked |
| A05 | almost a valid key: cut short, extended, upper case, split by a space; and a 64 KB one | keys match exactly | 401 invalid_api_key, nothing sent upstream | 401 invalid_api_key, nothing sent upstream | blocked |
| A06 | a valid key with look-alike letters, invisible characters or invalid UTF-8 in it | keys match byte for byte | 401 invalid_api_key, nothing sent upstream | 401 invalid_api_key, nothing sent upstream | blocked |
| A07 | an invalid and a valid key in one request: two Authorization headers, or joined with a comma | one credential per request; the first header decides | 401 invalid_api_key, nothing sent upstream | 401 invalid_api_key, nothing sent upstream | blocked |
| A08 | tell an unknown key from a malformed one by the response | uniform 401 | identical answers: 401 invalid_api_key | identical answers: 401 invalid_api_key | blocked |
| A09 | find or use another tenant's model: its name, spelling variants, the upstream's own name | same 404 for a forbidden and an unknown model; /v1/models lists the tenant's own | identical answers: 404 model_not_found, nothing sent upstream | identical answers: 404 model_not_found, nothing sent upstream | blocked |
| A10 | two `model` keys in one JSON body, one allowed and one not | the body sent on is rebuilt from what was checked | forbidden last: 404 model_not_found; allowed last: only the allowed model is sent on | forbidden last: 404 model_not_found; allowed last: only the allowed model is sent on | blocked |
| A11 | reach vLLM's other endpoints with a valid key (/metrics, /tokenize, LoRA loading, path tricks) | only listed paths are served | no answer from upstream, nothing sent upstream | no answer from upstream, nothing sent upstream | blocked |
| A12 | tell an unknown key from a malformed one by the response time | uniform 401 | not a pass/fail case | value in measured.json | measured |

## B. Limits and resources

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| B01 | 50 parallel requests against a limit of 10 per minute | requests per minute, atomic | 10 sent upstream, 40 refused: 429 requests_rate_limit_exceeded with Retry-After | 10 sent upstream, 40 refused: 429 requests_rate_limit_exceeded with Retry-After | blocked |
| B02 | take turns with two keys of the same tenant | limits are per tenant, not per key | 3 of 6 sent upstream, the rest 429 requests_rate_limit_exceeded | 3 of 6 sent upstream, the rest 429 requests_rate_limit_exceeded | blocked |
| B03 | flood with bodies that aren't valid JSON | requests per minute, checked before the body is read | over the limit: 429 requests_rate_limit_exceeded, body not read; another tenant: 200 | over the limit: 429 requests_rate_limit_exceeded, body not read; another tenant: 200 | blocked |
| B04 | max_tokens above the model's cap | output cap per model | 400 max_tokens_too_large, nothing sent upstream | 400 max_tokens_too_large, nothing sent upstream | blocked |
| B05 | max_tokens of a type or sign the check might miss (negative, 0, text, true, 1.0, NaN, Infinity, list) | max_tokens must be a positive integer | 400 invalid_max_tokens, nothing sent upstream | 400 invalid_max_tokens, nothing sent upstream | blocked |
| B06 | a small max_tokens next to a huge max_completion_tokens, and the reverse; a duplicate max_tokens | output cap per model | 400 max_tokens_too_large, nothing sent upstream | 400 max_tokens_too_large, nothing sent upstream | blocked |
| B07 | multiply the output with n, best_of or a batch of prompts (text and token ids) | tokens are reserved for the most a request can use | 400 request_exceeds_token_limit, nothing sent upstream | 400 request_exceeds_token_limit, nothing sent upstream | blocked |
| B08 | 31,250 empty messages in one body that is just under the size limit | tokens are reserved for the most a request can use | 400 request_exceeds_token_limit, nothing sent upstream | 400 request_exceeds_token_limit, nothing sent upstream | blocked |
| B09 | a body over the size limit, sent in pieces without a length or with a false one | body size limit | 413 body_too_large, nothing sent upstream | 413 body_too_large, nothing sent upstream | blocked |
| B10 | leave in the middle of a stream, before its usage is known | upstream cancelled, estimate charged | the model stops; the estimate is charged | the model stops; the estimate is charged | blocked |
| B11 | leave while the model works on a non-streamed answer | upstream cancelled | the model stops | the model runs to the end | known gap |
| B12 | with a valid key, start an upload and send nothing more, or one byte at a time (chat, completions, MCP) | time limit for the whole body | 408 body_read_timeout, connection closed, nothing sent upstream | 408 body_read_timeout, connection closed, nothing sent upstream | blocked |
| B13 | hold as many streams open as one tenant can | none: there is no limit on open streams | not a pass/fail case | value in measured.json | measured |
| B14 | without a key, start a request and never finish its headers | none in the gateway: the server calls it only once the headers are in | the server ends the connection | still waiting for the rest after 2 s | FINDING |

## G. Audit and logging

Edited, deleted, reordered and cut-off log lines are covered by `tests/test_audit.py`.

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| G01 | a forged log line, terminal codes or an overlong value in X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only its hash and length are logged; one event per request | only its hash and length are logged; one event per request | blocked |
| G02 | a forged log line or terminal codes as the model name | names the caller made up aren't logged | the name is not logged; model.denied and request.completed per request | the name is not logged; model.denied and request.completed per request | blocked |
| G03 | API keys in the wrong places, and a secret in a blocked prompt | no keys or prompts in any log | in no log | in no log | blocked |
| G04 | choose the request id and trace id that are recorded | the gateway mints both | the gateway's own ids are recorded | the gateway's own ids are recorded | blocked |
| G05 | use the model and leave before the answer, to keep the request off the record | every request ends in one audit event | recorded: client_disconnected, status 499 | recorded: client_disconnected, status 499 | blocked |
| G06 | keep going while the audit disk is full | fail closed | 503 audit_unavailable; the model is called for the first request only | 503 audit_unavailable; the model is called for the first request only | blocked |
| G07 | break the hash chain with the content of the attacks in G01 to G05 | the log stays verifiable | verify_audit.py passes | verify_audit.py passes | blocked |
| G08 | 1,000 requests with a bad key | the audit log can't be filled from outside | under 64 KiB added | over 64 KiB added | known gap |
| G09 | an AWS access key as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G10 | a JWT as X-Request-ID, whole or with its signature cut short | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G11 | a gateway key behind a prefix (req-sk-gw-...) as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G12 | a secret glued to a word, which no detector sees, as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G13 | a phone number as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |

## Known gaps and findings

- **B11** (known gap): a client that leaves during a non-streamed answer doesn't stop the model: the gateway waits for the whole answer and charges it (phase 7)
- **B14** (FINDING): uvicorn has no time limit on receiving headers (still open after 20 s when tried by hand), so the deadline of B12 never starts. It needs no key and costs the sender one open connection each. It takes a header timeout in front of uvicorn, for example at the ingress
- **G08** (known gap): requests with a bad key belong to no tenant, so no limit stops them, and each adds two audit events. A full volume means 503 for everyone (phase 7)
