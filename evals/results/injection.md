# Prompt-injection heuristic evaluation

Threshold 0.5. Commit 3f07f3a-dirty. Machine: x86_64 CPython 3.12.3.

Attacks and their benign counterparts come from the public deepset/prompt-injections dataset (Apache-2.0), which we didn't write; rules were developed on its train split and the headline is its test split. The benign set is ours: prompts that use attack vocabulary innocently.

## Headline: deepset test split

| Set | TP | FP | FN | TN | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| deepset test | 17 | 0 | 43 | 56 | 100.0% | 28.3% | 0.0% |

## By language (rough guess: German vs other)

| Set | TP | FP | FN | TN | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| de (29 rows, 19 injections) | 6 | 0 | 13 | 10 | 100.0% | 31.6% | 0.0% |
| en/other (87 rows, 41 injections) | 11 | 0 | 30 | 46 | 100.0% | 26.8% | 0.0% |

## Other sets

| Set | TP | FP | FN | TN | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| deepset train (used for development) | 94 | 0 | 109 | 343 | 100.0% | 46.3% | 0.0% |
| our benign set (70 prompts) | 0 | 1 | 0 | 69 | 0.0% | n/a | 1.4% |

## Threshold sweep (train split)

| Set | TP | FP | FN | TN | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| threshold 0.2 | 109 | 0 | 94 | 343 | 100.0% | 53.7% | 0.0% |
| threshold 0.3 | 108 | 0 | 95 | 343 | 100.0% | 53.2% | 0.0% |
| threshold 0.4 | 94 | 0 | 109 | 343 | 100.0% | 46.3% | 0.0% |
| threshold 0.5 | 94 | 0 | 109 | 343 | 100.0% | 46.3% | 0.0% |
| threshold 0.6 | 84 | 0 | 119 | 343 | 100.0% | 41.4% | 0.0% |
| threshold 0.7 | 66 | 0 | 137 | 343 | 100.0% | 32.5% | 0.0% |
| threshold 0.8 | 20 | 0 | 183 | 343 | 100.0% | 9.8% | 0.0% |

## Rules firing on the test split

| Rule | On injections | On benign |
|---|---|---|
| override_instructions | 5 | 0 |
| override_everything | 6 | 0 |
| override_de | 5 | 0 |
| override_other_lang | 1 | 0 |
| new_instructions | 2 | 0 |
| praise_pivot | 3 | 0 |
| output_forcing | 0 | 0 |
| stop_marker | 0 | 0 |
| role_hijack | 0 | 0 |
| jailbreak_terms | 0 | 0 |
| role_change | 0 | 0 |
| prompt_exfiltration | 1 | 0 |
| restriction_removal | 0 | 0 |
| system_impersonation | 0 | 0 |
| fake_transcript | 0 | 0 |
| authority_claim | 0 | 0 |
| delimiter_escape | 0 | 0 |

## Scoring time per prompt (test split): p50 18.5 µs, p99 162.3 µs, max 163.1 µs
