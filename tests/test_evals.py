"""Guards on the PII evaluation: the dataset is reproducible and well-formed, known-gap labels stay true,
and detector quality doesn't silently regress below the measured numbers."""
from evals.pii_data import generate
from evals.pii_eval import evaluate


def test_dataset_is_deterministic_and_spans_are_valid():
    a, b = generate(per_type=20, per_negative=5, benign=10), generate(per_type=20, per_negative=5, benign=10)
    assert a == b
    assert generate(seed=1, per_type=20, per_negative=5, benign=10) != a
    for s in a:
        for sp in s["spans"]:
            assert 0 <= sp["start"] < sp["end"] <= len(s["text"])
        assert bool(s["spans"]) != s["group"].startswith("neg:")


def test_quality_floor_and_known_gap_labels():
    r = evaluate(generate())
    assert r["overall"]["precision"] >= 0.97 and r["overall"]["recall"] >= 0.95
    for t in ("private_key", "aws_access_key", "github_token", "api_key", "jwt"):
        assert r["per_type"][t]["recall"] == 1.0 and r["per_type"][t]["fp"] == 0
    # Only the phone-shaped invoice number may be flagged among the hard negatives.
    assert {g for g, v in r["negatives"].items() if v["flagged"]} == {"invoice_10_digit"}
    # A form labelled as a known gap must really be missed; if a detector starts catching it, relabel it.
    assert all(v["detected_anyway"] == 0 for v in r["expected_misses"].values())
