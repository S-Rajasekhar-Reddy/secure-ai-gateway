# Secret/PII detector evaluation

Dataset: seeded synthetic (`evals/pii_data.py`, seed 20261220), 3160 samples. Commit 3f07f3a. Machine: x86_64 CPython 3.12.3.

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

## Detector time per sample: p50 10.6 µs, p99 85.9 µs, max 173.3 µs
