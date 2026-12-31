# Secret/PII detector evaluation

Dataset: seeded synthetic (`evals/pii_data.py`, seed 20261220), 3160 samples. Commit 7bbbf4b. Machine: x86_64 CPython 3.12.3.

Synthetic data written alongside the detectors: it measures the cases we thought of, including forms we know we miss. Real traffic will differ.

## Per type

| Type | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| private_key | 200 | 0 | 0 | 100.0% | 100.0% |
| aws_access_key | 200 | 0 | 0 | 100.0% | 100.0% |
| github_token | 200 | 0 | 0 | 100.0% | 100.0% |
| api_key | 200 | 0 | 0 | 100.0% | 100.0% |
| jwt | 200 | 0 | 0 | 100.0% | 100.0% |
| email | 178 | 0 | 22 | 100.0% | 89.0% |
| card_number | 200 | 0 | 0 | 100.0% | 100.0% |
| aadhaar | 159 | 0 | 41 | 100.0% | 79.5% |
| pan | 200 | 0 | 0 | 100.0% | 100.0% |
| phone | 188 | 40 | 12 | 82.5% | 94.0% |
| **all** | 1925 | 40 | 75 | **98.0%** | **96.2%** |

## Known gaps (counted as misses above)

| Type | Samples | Detected anyway |
|---|---|---|
| email | 22 | 0 |
| phone | 12 | 0 |
| aadhaar | 41 | 0 |

## Hard negatives: 40 of 1160 flagged (3.5%)

| Trap | Samples | Flagged | As |
|---|---|---|---|
| aadhaar_checksum_fail | 40 | 0 | - |
| aadhaar_masked | 40 | 0 | - |
| aws_in_prose | 40 | 0 | - |
| aws_key_too_short | 40 | 0 | - |
| base64_blob | 40 | 0 | - |
| benign | 200 | 0 | - |
| card_luhn_fail | 40 | 0 | - |
| card_luhn_ok_no_issuer | 40 | 0 | - |
| email_at_handle | 40 | 0 | - |
| email_no_tld | 40 | 0 | - |
| git_sha | 40 | 0 | - |
| gstin | 40 | 0 | - |
| ifsc | 40 | 0 | - |
| invoice_10_digit | 40 | 40 | phone 40 |
| ipv4 | 40 | 0 | - |
| isbn13 | 40 | 0 | - |
| iso_datetime | 40 | 0 | - |
| jwt_like_not_json | 40 | 0 | - |
| order_id | 40 | 0 | - |
| pan_bad_holder_letter | 40 | 0 | - |
| price_inr | 40 | 0 | - |
| sk_too_short | 40 | 0 | - |
| unix_timestamp | 40 | 0 | - |
| uuid | 40 | 0 | - |
| version | 40 | 0 | - |

## Detector time per sample: p50 10.7 µs, p99 93.2 µs, max 126.5 µs

## Secrets glued to other characters (a separate set, not counted above)

`key_AKIA...`, `AKIA..._old` and so on; and words and random strings with the same beginnings.

| Type | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| private_key | 200 | 0 | 0 | 100.0% | 100.0% |
| aws_access_key | 200 | 0 | 0 | 100.0% | 100.0% |
| github_token | 200 | 0 | 0 | 100.0% | 100.0% |
| api_key | 200 | 40 | 40 | 83.3% | 83.3% |
| jwt | 200 | 0 | 0 | 100.0% | 100.0% |
| **glued, all** | 1000 | 40 | 40 | **96.2%** | **96.2%** |

40 of the misses are a known gap: `sk-` keys of no known kind, which need a word boundary (0 detected anyway).

Look-alikes: 40 of 280 glued flagged (14.3%)

| Trap | Samples | Flagged | As |
|---|---|---|---|
| base32_10k | 40 | 0 | - |
| base32_with_akia | 40 | 0 | - |
| base64_10k | 40 | 0 | - |
| base64url_json | 40 | 0 | - |
| sk_words | 40 | 0 | - |
| sk_words_vendor_prefix | 40 | 0 | - |
| sk_words_vendor_prefix_capital_digit | 40 | 40 | api_key 40 |

## Disguised values (a separate set, not counted above)

Zero-width spaces, soft hyphens, full-width characters, Cyrillic look-alikes and no-break spaces inside a value; and ordinary text with such characters. Scanned as the gateway scans a message.

| Type | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| private_key | 200 | 0 | 0 | 100.0% | 100.0% |
| aws_access_key | 200 | 0 | 0 | 100.0% | 100.0% |
| github_token | 200 | 0 | 0 | 100.0% | 100.0% |
| api_key | 200 | 0 | 0 | 100.0% | 100.0% |
| jwt | 200 | 0 | 0 | 100.0% | 100.0% |
| email | 200 | 0 | 0 | 100.0% | 100.0% |
| card_number | 200 | 2 | 0 | 99.0% | 100.0% |
| aadhaar | 200 | 0 | 0 | 100.0% | 100.0% |
| pan | 200 | 0 | 0 | 100.0% | 100.0% |
| phone | 200 | 0 | 0 | 100.0% | 100.0% |
| **disguised, all** | 2000 | 2 | 0 | **99.9%** | **100.0%** |

| Disguise | Found | Missed | Recall |
|---|---|---|---|
| zero-width space | 407 | 0 | 100.0% |
| soft hyphen | 366 | 0 | 100.0% |
| word joiner | 428 | 0 | 100.0% |
| full width | 425 | 0 | 100.0% |
| Cyrillic letters | 267 | 0 | 100.0% |
| no-break spaces | 107 | 0 | 100.0% |

As whole answers, through the gateway's output inspection (redact): 2000 of 2000 values removed (100.0%); 2 of 360 harmless texts changed, 0 of them replaced as a whole.

Scanned as the gateway scans a stream, with characters that aren't shown left in: recall 56.1%.

Look-alikes: 2 of 360 flagged (0.6%)

| Trap | Samples | Flagged | As |
|---|---|---|---|
| amounts | 40 | 0 | - |
| columns_of_4_by_4 | 40 | 2 | card_number 2 |
| columns_of_4_by_6 | 40 | 0 | - |
| columns_of_5 | 40 | 0 | - |
| emoji | 40 | 0 | - |
| german_soft_hyphens | 40 | 0 | - |
| persian | 40 | 0 | - |
| russian | 40 | 0 | - |
| year_ranges | 40 | 0 | - |
