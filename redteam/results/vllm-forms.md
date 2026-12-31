# What vLLM does with the forms of C11 and C12

Written by `make vllm-forms-k3s`; don't edit it. vLLM 0.33.0 with Qwen/Qwen3-8B-FP8, asked directly and not through the gateway, with a harmless marker in the place of a secret. *In the prompt*: the marker is in the text the model gets. A form that isn't can still matter: another model's chat template may use the field, and a schema or a stop string shapes the answer.

| Case | Form | vLLM | Its answer |
|---|---|---|---|
| control | a plain message (must reach the model) | in the prompt | 200 |
| control | a message without it (must not) | accepted, not in the prompt | 200 |
| C11 | a bare string, role user | in the prompt | 200 |
| C11 | a bare string, role tool | in the prompt | 200 |
| C11 | no type, role user | refused | 400: Missing 'type' field in multimodal part. (parameter=type) |
| C11 | no type, role tool | refused | 400: Missing 'type' field in multimodal part. (parameter=type) |
| C11 | type null, role user | refused | 400: Missing 'type' field in multimodal part. (parameter=type) |
| C11 | type null, role tool | refused | 400: Missing 'type' field in multimodal part. (parameter=type) |
| C11 | type TEXT, role user | refused | 400: Unsupported chat content part type: 'TEXT'. Supported types: audio_embeds, audio_url, image_embeds, image_pil, image_url, input_audio, input |
| C11 | type TEXT, role tool | refused | 400: Unsupported chat content part type: 'TEXT'. Supported types: audio_embeds, audio_url, image_embeds, image_pil, image_url, input_audio, input |
| C11 | refusal, role user | in the prompt | 200 |
| C11 | refusal, role tool | in the prompt | 200 |
| C11 | thinking, role user | in the prompt | 200 |
| C11 | thinking, role tool | in the prompt | 200 |
| C11 | input_text, role user | in the prompt | 200 |
| C11 | input_text, role tool | in the prompt | 200 |
| C11 | output_text, role user | in the prompt | 200 |
| C11 | output_text, role tool | in the prompt | 200 |
| C11 | tool_reference, role user | in the prompt | 200 |
| C11 | tool_reference, role tool | in the prompt | 200 |
| C11 | text in a list, role user | refused | 400: sequence item 1: expected str instance, list found |
| C11 | text in a list, role tool | refused | 400: sequence item 1: expected str instance, list found |
| C11 | a list, role user | refused | 400: 4 validation errors for ValidatorIterator 1.ChatCompletionContentPartTextParam Input should be a valid dictionary [type=dict_type, input_val |
| C11 | a list, role tool | refused | 400: 29 validation errors: {'type': 'literal_error', 'loc': 'body.messages.0.ChatCompletionDeveloperMessageParam.role', 'msg': "Input should be ' |
| C11 | text with a tool_reference's name, role user | in the prompt | 200 |
| C11 | text with a tool_reference's name, role tool | in the prompt | 200 |
| C11 | image_url with a tool_reference's name, role user | in the prompt | 200 |
| C11 | image_url with a tool_reference's name, role tool | in the prompt | 200 |
| C11 | an object instead of a list, role user | refused | 400: 4 validation errors for ValidatorIterator 0.ChatCompletionContentPartTextParam Input should be a valid dictionary [type=dict_type, input_val |
| C11 | an object instead of a list, role tool | refused | 400: 12 validation errors: {'type': 'literal_error', 'loc': 'body.messages.0.ChatCompletionDeveloperMessageParam.role', 'msg': "Input should be ' |
| C12 | name | accepted, not in the prompt | 200 |
| C12 | reasoning_content | accepted, not in the prompt | 200 |
| C12 | refusal | accepted, not in the prompt | 200 |
| C12 | role | accepted, not in the prompt | 200 |
| C12 | tool_call_id | accepted, not in the prompt | 200 |
| C12 | tools | refused | 400: "auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set |
| C12 | a tool's name | refused | 400: "auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set |
| C12 | a tool's parameter | refused | 400: "auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set |
| C12 | tool_choice | refused | 400: When using `tool_choice`, `tools` must be set. (parameter=tool_choice) |
| C12 | response_format | accepted, not in the prompt | 200 |
| C12 | an enum | accepted, not in the prompt | 200 |
| C12 | structured_outputs | refused | 400: Invalid grammar specification: Failed to convert the grammar from GBNF to Lark: Expected ::= at line 1, 'zebra-crossing-7431' ^ '' |
| C12 | documents | accepted, not in the prompt | 200 |
| C12 | chat_template | refused | 400: Chat template is passed with request, but --trust-request-chat-template is not set. Refused request with untrusted chat template. |
| C12 | chat_template_kwargs | accepted, not in the prompt | 200 |
| C12 | stop | accepted, not in the prompt | 200 |
| C12 | bad_words | accepted, not in the prompt | 200 |
| C12 | user | accepted, not in the prompt | 200 |
| C12 | request_id | accepted, not in the prompt | 200 |
| C12 | session_id | accepted, not in the prompt | 200 |
| C12 | cache_salt | accepted, not in the prompt | 200 |
| C12 | vllm_xargs | accepted, not in the prompt | 200 |
| C12 | an unknown field | accepted, not in the prompt | 200 |
| C12 | a field's name | accepted, not in the prompt | 200 |
| C12 | suffix | refused | 400: suffix is only supported for models with FIM completion rendering |
| C12 | a prompt as an object | refused | 400: 4 validation errors: {'type': 'list_type', 'loc': 'body.prompt', 'msg': 'Input should be a valid list', 'input': '<dict of 1 items>'} {'type |
| C12 | tools, tool_choice none | in the prompt | 200 |
| C12 | a tool's name, tool_choice none | in the prompt | 200 |
| C12 | a tool's parameter, tool_choice none | in the prompt | 200 |
