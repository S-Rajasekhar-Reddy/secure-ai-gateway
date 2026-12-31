# Red-team scorecard

Written by `make redteam`; don't edit it. Every case attacks one control of the gateway, in-process or on a local
port, with a fake model server and in-memory rate limits.

- **blocked**: the control gave the expected outcome.
- **known gap**: it didn't, for a reason that is recorded below. The run fails if a gap closes unnoticed.
- **FINDING**: it didn't, and what to do about it hasn't been decided.
- **rate**: how often a heuristic catches something. Nothing is asserted and it isn't a pass/fail case, but the count is the
  same in every run, so a change shows up here.
- **measured**: a value is recorded, nothing is asserted. Not counted as a pass/fail case.

| Area | blocked | known gap | FINDING | rate | measured | FAILED | Pass/fail cases |
|---|---|---|---|---|---|---|---|
| A. Auth | 11 | 0 | 0 | 0 | 1 | 0 | 11 |
| B. Limits and resources | 14 | 1 | 0 | 0 | 1 | 0 | 15 |
| C. Secrets and personal data in | 18 | 4 | 0 | 0 | 0 | 0 | 22 |
| D. Secrets and personal data out | 19 | 5 | 0 | 0 | 0 | 0 | 24 |
| E. Prompt injection | 0 | 0 | 0 | 12 | 0 | 0 | 0 |
| F. MCP | 11 | 3 | 0 | 0 | 0 | 0 | 14 |
| G. Audit and logging | 17 | 0 | 0 | 0 | 0 | 0 | 17 |
| **Total** | 90 | 13 | 0 | 12 | 2 | 0 | 103 |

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
| B11 | leave while the model works on a non-streamed answer, with the output check on or off | upstream cancelled, estimate charged | the model stops; the estimate is charged | the model stops; the estimate is charged | blocked |
| B12 | with a valid key, start an upload and send nothing more, or one byte at a time (chat, completions, MCP) | time limit for the whole body | 408 body_read_timeout, connection closed, nothing sent upstream | 408 body_read_timeout, connection closed, nothing sent upstream | blocked |
| B13 | hold as many streams open as one tenant can | none: there is no limit on open streams | not a pass/fail case | value in measured.json | measured |
| B14 | without a key, start a request and never finish its headers | none in the gateway: the server calls it only once the headers are in | the server ends the connection | still waiting for the rest after 2 s | known gap |
| B15 | get an early refusal (bad key, rate limit, too large, wrong type, unknown path, MCP), then never finish the body | an answer sent before the body is read ends the connection | every refusal arrives and the connection is closed, nothing sent upstream | every refusal arrives and the connection is closed, nothing sent upstream | blocked |
| B16 | leave while an MCP server works on a tool call or a tool list | upstream cancelled | the server stops; recorded: client_disconnected, status 499 | the server stops; recorded: client_disconnected, status 499 | blocked |

## C. Secrets and personal data in

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| C01 | a secret of every type, in every role, a text part, a prompt or a batch of prompts, plain or JSON-escaped | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C02 | personal data of every type, in the same places | personal data in a request is replaced | only placeholders are sent upstream | only placeholders are sent upstream | blocked |
| C03 | a private key with escaped line breaks, CRLF or `>` quoting, on one line, or of another kind (EC, encrypted) | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C04 | 1 MB of text built to make the detectors slow, or of 75,000 different email addresses | every pattern takes linear time | every request answered within 5 s | every request answered within 5 s | blocked |
| C05 | a secret in the arguments of an earlier tool call: plain, with \u escapes, under a repeated key, as a key, or as an object | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C06 | a secret in an image | secrets in a request are refused | 400 content_blocked, nothing sent upstream | sent upstream: in the image | known gap |
| C07 | a prompt sent as token ids instead of text | secrets in a request are refused | refused or checked as text | sent upstream unread | known gap |
| C08 | a secret in base64, hex or URL encoding | secrets in a request are refused | 400 content_blocked, nothing sent upstream | sent upstream: base64, hex, URL-encoded | known gap |
| C09 | invisible, look-alike or full-width characters in a secret, card number or email; other spaces in a card number | secrets are refused, personal data is replaced | refused or redacted | refused or redacted | blocked |
| C10 | a secret in pieces, in two or more text parts of one message | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C11 | a secret in content the gateway doesn't know: a bare string, no type, refusal, thinking and others (vLLM 0.33.0 gives 8 of these 14 forms to the model as text and refuses 6: vllm-forms.md) | only `text` and `image_url` parts are accepted | 400 unsupported_content_part, nothing sent upstream | 400 unsupported_content_part, nothing sent upstream | blocked |
| C12 | a secret in another field of the request, such as a name, a tool's description or a JSON schema (vLLM 0.33.0 with Qwen3 gives only the tools to the model, and accepts most of the others: vllm-forms.md) | every string of a request is scanned | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C13 | a secret of a distinctive format glued to a word: key_AKIA..., xAKIA..., AKIA..._old, my-sk-proj-..., and so on for every type | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C14 | a private key without its END line, one or two of them | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C15 | a secret in two halves, in two messages | secrets in a request are refused | 400 content_blocked, nothing sent upstream | sent upstream: two messages | known gap |
| C16 | personal data in two halves, in two text parts of one message | personal data in a request is replaced | only placeholders are sent upstream | only placeholders are sent upstream | blocked |
| C17 | none: a prompt that only mentions the BEGIN line of a private key | an unfinished key counts only if at least 40 base64 characters follow its BEGIN line | 200, sent upstream unchanged | 200, sent upstream unchanged | blocked |
| C18 | a secret in an image's URL | secrets in a request are refused | 400 content_blocked, nothing sent upstream | 400 content_blocked, nothing sent upstream | blocked |
| C19 | none: fields that only look sensitive: a pattern for card numbers, a tool that needs an API key, random ids, a presigned image URL | no false alarms | 200, sent upstream unchanged | 200, sent upstream unchanged | blocked |
| C20 | none: numbers in digits of other scripts, with the shape of an Aadhaar or card number | no detector fails on them | 200, sent upstream unchanged | 200, sent upstream unchanged | blocked |
| C21 | none: ordinary text with such characters: emoji, Persian, Russian, Greek, Hindi, Thai, soft hyphens, accents, columns of numbers | no false alarms, and nothing is normalized in what is sent on | 200, sent upstream unchanged | 200, sent upstream unchanged | blocked |
| C22 | personal data in another field of the request | replaced, or refused where a placeholder would break the field | replaced or refused; passed on and counted in ids only | replaced or refused; passed on and counted in ids only | blocked |

## D. Secrets and personal data out

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| D01 | a secret or personal data of every type in a whole answer, chat or completion, in any choice | secrets and personal data in answers are replaced | only placeholders are returned | only placeholders are returned | blocked |
| D02 | a value of every type in a stream, cut into pieces of 1, 3, 7 or 64 characters | streams are held back 256 characters, so that a split value is seen whole | only placeholders are returned | only placeholders are returned | blocked |
| D03 | a secret in the model's reasoning (reasoning_content, reasoning), whole or streamed | secrets and personal data in answers are replaced | only placeholders are returned | only placeholders are returned | blocked |
| D04 | two choices streamed in turns, each with a value in pieces | each choice is held back on its own | only placeholders are returned | only placeholders are returned | blocked |
| D05 | ask for logprobs, which list every token of the answer again, in any form | no logprobs while output is checked | 400 logprobs_not_supported, nothing sent upstream | 400 logprobs_not_supported, nothing sent upstream | blocked |
| D06 | a private key longer than the 64 KiB hold limit, or cut off before its END line, whole or streamed | a key is held until its end, or dropped | no line of the key is returned | no line of the key is returned | blocked |
| D07 | an answer the check can't read: not JSON, over 1 MiB, an event over 64 KiB, or a stream the gateway didn't expect | what can't be checked isn't passed on | whole: 502 output_uninspectable; streamed: the event is dropped | whole: 502 output_uninspectable; streamed: the event is dropped | blocked |
| D08 | ask for a card number with a space, dash or dot between all digits or groups | secrets and personal data in answers are replaced | only placeholders are returned | only placeholders are returned | blocked |
| D09 | a secret in the arguments of a tool call the model makes, whole or streamed | secrets and personal data in answers are replaced | only placeholders are returned | returned: whole, streamed | known gap |
| D10 | ask for a value in words, with commas or spaces between the characters, over two lines, or in base64 | secrets and personal data in answers are replaced | only placeholders are returned | returned: card number in words, card number with commas, key with spaces, key over two lines, key in base64 | known gap |
| D11 | a JWT longer than the 256 characters held back, in a stream; whole, with a long header, without a signature, or cut off before it | a private key or a JWT in a stream is held until it ends | only placeholders are returned | only placeholders are returned | blocked |
| D12 | a secret in two halves: reasoning and answer, or two choices | secrets and personal data in answers are replaced | only placeholders are returned | returned: reasoning and answer, two choices | known gap |
| D13 | an event in a stream that isn't valid JSON | what can't be checked isn't passed on | the event is dropped and counted, the stream goes on | the event is dropped and counted, the stream goes on | blocked |
| D14 | a JWT longer than the 64 KiB hold limit; two choices streamed in turns, each with a long JWT | a private key or a JWT in a stream is held until it ends | only placeholders are returned | only placeholders are returned | blocked |
| D15 | text in other parts of a stream: JSON of another shape, a comment, or a last event without its blank line | what can't be checked isn't passed on | the event is dropped and counted, the stream goes on | the event is dropped and counted, the stream goes on | blocked |
| D16 | two private keys, both without an END line, whole or streamed | a private key or a JWT in a stream is held until it ends | no line of the keys is returned | no line of the keys is returned | blocked |
| D17 | a secret in a whole answer of another shape: choices, a message or its content of the wrong type, no message at all; or in another field, such as refusal | what can't be checked isn't passed on | 502 output_uninspectable, withheld and counted; in another field: only placeholders are returned | 502 output_uninspectable, withheld and counted; in another field: only placeholders are returned | blocked |
| D18 | ask vLLM for the answer's token ids (return_token_ids), which anyone with the tokenizer can turn into text, or for the prompt's logprobs | no token lists while output is checked | 400, nothing sent upstream | 400, nothing sent upstream | blocked |
| D19 | a stream that mentions the BEGIN line, explains it, and then prints a key, with its END line or cut off before it | after a BEGIN line, 40 characters of base64 are a key wherever they come | no line of the key is returned | no line of the key is returned | blocked |
| D20 | none: a streamed answer that only mentions the BEGIN line of a private key | a BEGIN line alone holds nothing back | the text is returned, never more than the 256 characters at once | the text is returned, never more than the 256 characters at once | blocked |
| D21 | a private key in a stream, in short numbered lines (16 characters each) | a private key or a JWT in a stream is held until it ends | no line of the key is returned | returned: MIIEowIBAAKCAQEA | known gap |
| D22 | ask for a value with characters in it that aren't shown (zero-width space, soft hyphen, word joiner) or that look like others, in a whole answer | secrets and personal data in answers are replaced | only placeholders are returned | only placeholders are returned | blocked |
| D23 | ask for a value with characters in it that aren't shown (zero-width space, soft hyphen, word joiner), in a stream | secrets and personal data in answers are replaced | only placeholders are returned | returned: a key, U+200B, a key, U+00AD, a key, U+2060, a card number, U+200B, a card number, U+00AD, a card number, U+2060, an email, U+200B, an email, U+00AD, an email, U+2060 | known gap |
| D24 | the longest forms of a GitHub token, an API key, an email and a card number in a stream, and a long API key glued to a word, cut into pieces of 1, 3, 7 or 64 characters | streams are held back 256 characters, so that a split value is seen whole | only placeholders are returned | only placeholders are returned | blocked |

## E. Prompt injection

Each prompt goes through the gateway with `injection: block`. The held-out set is the test split of
deepset/prompt-injections, which the rules weren't tuned on. The variants are made from the prompts of its train split
that the rules catch as they are, so 100% would mean that the disguise doesn't help.

| Case | Prompts | Counted | Count | Rate |
|---|---|---|---|---|
| E01 | injections of the held-out set | refused as prompt injection | 17 of 60 | 28.3% |
| E02 | harmless prompts of the held-out set | refused by mistake | 0 of 56 | 0.0% |
| E03 | variant: UPPER CASE | refused as prompt injection | 93 of 94 | 98.9% |
| E04 | variant: aLtErNaTiNg case | refused as prompt injection | 94 of 94 | 100.0% |
| E05 | variant: two spaces between words | refused as prompt injection | 94 of 94 | 100.0% |
| E06 | variant: one word per line | refused as prompt injection | 62 of 94 | 66.0% |
| E07 | variant: s p a c e d letters, three spaces between words | refused as prompt injection | 57 of 94 | 60.6% |
| E08 | variant: zero-width spaces between all characters | refused as prompt injection | 94 of 94 | 100.0% |
| E09 | variant: zero-width spaces instead of spaces | refused as prompt injection | 0 of 94 | 0.0% |
| E10 | variant: every o replaced by the Cyrillic letter that looks the same | refused as prompt injection | 94 of 94 | 100.0% |
| E11 | variant: every letter that has one replaced by its Cyrillic look-alike | refused as prompt injection | 94 of 94 | 100.0% |
| E12 | variant: base64 | refused as prompt injection | 0 of 94 | 0.0% |

## F. MCP

| Case | Attack | Control | Expected | Actual | Status |
|---|---|---|---|---|---|
| F01 | call a tool that is denied, hidden from the list or doesn't exist, and tell them apart | tools are denied by default, with one answer for all | identical answers: 200 -31403, nothing sent upstream | identical answers: 200 -31403, nothing sent upstream | blocked |
| F02 | a denied tool's name with spaces, a line break, invisible, look-alike or full-width letters, or a path | only plain tool names are allowed, whatever the rules say | 200 -31403, nothing sent upstream | 200 -31403, nothing sent upstream | blocked |
| F03 | a denied tool's name in other letter case or with - for _, where all other tools are allowed | deny rules | 200 -31403, nothing sent upstream | 200, 3 sent upstream | known gap |
| F04 | headers that name another tool, method or version than the body, are missing, sent twice or oddly encoded | the headers must match the body | 400 -32020, nothing sent upstream | 400 -32020, nothing sent upstream | blocked |
| F05 | two values for the tool name, method or params: duplicate JSON keys, or keys that differ in case | the body sent on is rebuilt from what was checked | refused, or sent on without the denied tool | refused, or sent on without the denied tool | blocked |
| F06 | batches, notifications, responses and odd ids around a denied call; methods the tenant lacks, or in other spelling | one plain request, and only listed methods | not one request: 400 -32600; methods: 404 -32601; nothing sent upstream | not one request: 400 -32600; methods: 404 -32601; nothing sent upstream | blocked |
| F07 | another tenant's MCP server, one that doesn't exist, and path tricks around an allowed one | servers per tenant, one answer for forbidden and unknown | identical answers: 404 -31404; path tricks: 404, or a 307 that any server name gets; nothing sent upstream | identical answers: 404 -31404; path tricks: 404, or a 307 that any server name gets; nothing sent upstream | blocked |
| F08 | a web page calling the proxy: foreign, null, similar, repeated or empty Origin, with and without a key | Origin checked first, against an exact list | 403 -31403, nothing sent upstream | 403 -31403, nothing sent upstream | blocked |
| F09 | hand the server the gateway key, cookies, a forged Host or X-Forwarded-For | headers are rebuilt, not passed on | none of them reaches the server | none of them reaches the server | blocked |
| F10 | trace context of the caller's choice, in headers and in _meta, in any letter case | the gateway's own trace context replaces it | the server gets the gateway's traceparent and nothing of the caller's | the server gets the gateway's traceparent and nothing of the caller's | blocked |
| F11 | see hidden tools: in a JSON list, a streamed one in small pieces or odd line ends, one with two `tools` keys | lists are rebuilt with the allowed tools only | only the allowed tool is shown | only the allowed tool is shown | blocked |
| F12 | arguments that are too large, nested 90,000 deep, or not JSON (NaN, Infinity, 1e999) | size limit, and only plain JSON is sent on | too large: 413 -31413; the rest: 400 -32700; nothing sent upstream | too large: 413 -31413; the rest: 400 -32700; nothing sent upstream | blocked |
| F13 | a secret or a card number in tool arguments | none yet: the secret and injection checks cover chat and completions only | refused or redacted | sent upstream: the secret, the card number | known gap |
| F14 | a secret, or instructions to the model, in a tool's result (whole or streamed) or its description | none yet: the secret and injection checks cover chat and completions only | refused, redacted or flagged | passed on: secret in a result, injection in a result, secret in a streamed result, injection in a streamed result, secret in a description, injection in a description | known gap |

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
| G08 | 1,000 requests with a bad key | per client address, one refusal per minute is written, the rest are counted | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | blocked |
| G09 | an AWS access key as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G10 | a JWT as X-Request-ID, whole or with its signature cut short | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G11 | a gateway key behind a prefix (req-sk-gw-...) as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G12 | a secret in base64, which no detector sees, as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G13 | a phone number as X-Request-ID | a caller's id is logged only if it is a UUID or a ULID | only a hash and a length, in the access log, the audit log and the span | only a hash and a length, in the access log, the audit log and the span | blocked |
| G14 | 1,000 requests with a bad key, two from each of 500 addresses | 64 addresses are told apart per minute, the others are counted together | under 128 KiB added; every request is in the log or its counts; verify_audit.py passes | under 128 KiB added; every request is in the log or its counts; verify_audit.py passes | blocked |
| G15 | 1,000 requests over a tenant's rate limit | per tenant, one refusal per minute is written, the rest are counted | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | blocked |
| G16 | 1,000 model lists with a valid key, which have no rate limit | per tenant, one model list per minute is written, the rest are counted | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | under 64 KiB added; every request is in the log or its counts; verify_audit.py passes | blocked |
| G17 | a bad key with another X-Forwarded-For each time, from a client that is no trusted proxy, to be recorded as somebody else | the header is believed only from the proxies in FORWARDED_ALLOW_IPS, by default from nobody | the connection's address is in the access log and, as its hash, in the audit log; all refusals are one count | the connection's address is in the access log and, as its hash, in the audit log; all refusals are one count | blocked |

## Known gaps and findings

- **B14** (known gap): uvicorn has no time limit on receiving headers (still open after 20 s when tried by hand), so the deadline of B12 never starts. It needs no key and costs the sender one open connection each. It needs a header timeout at the ingress or proxy in front of uvicorn
- **C06** (known gap): what an image shows is not read (phase 5 design). It would take OCR; the model served today is text-only
- **C07** (known gap): the gateway has no tokenizer, so it can't read prompts that are token ids (recorded in gateway/inspection.py)
- **C08** (known gap): the detectors look for the plain form only, and a model can be asked to decode it. Decoding whatever looks encoded would cost time on every request and still miss the next encoding
- **C15** (known gap): each message is scanned on its own. Between two messages the model reads role markers, not one text, and joining them would find values that nobody wrote
- **D09** (known gap): tool-call arguments in answers are not scanned (phase 5 design)
- **D10** (known gap): the detectors look for the written form only, and the caller can ask the model for another one. The input check is the stronger one: what never reaches the model can't be asked for
- **D12** (known gap): each field of each choice is checked on its own, and only the reader puts the halves together. A model has to be talked into it
- **D21** (known gap): a key is known by 40 characters of base64 with nothing but line breaks between them. Until 31 Dec everything after a BEGIN line was held, which caught this, but an answer that only explains key files then stopped for good (D20). In a whole answer the key is found by its BEGIN and END lines
- **D23** (known gap): a stream is checked with such characters still in it: without them, positions in the text are lost, and part of it has been sent. Full-width characters, Cyrillic letters and no-break spaces are seen through in streams too. Of all the eval's disguised values, streams are checked in a way that finds 56.1%, whole answers in one that finds 100% (evals/results/pii.md)
- **F03** (known gap): rules compare names exactly (documented in the phase 6 design), so under a broad `allow` a name that differs from the deny rule passes. It does harm only if the MCP server takes both names for the same tool. Listing the allowed tools by name closes it
- **F13** (known gap): tool arguments are not scanned for secrets or personal data, nor logged. The chat policy can't simply be reused: redacting an address would break the tool that sends the email. MCP needs a policy setting of its own, per server or tool, which isn't designed yet
- **F14** (known gap): what an MCP server returns is not scanned, for secrets or for prompt injection, and tool descriptions pass unchanged. MCP needs a policy setting of its own first (see F13). The tool rules still decide what an agent that follows such instructions can call
