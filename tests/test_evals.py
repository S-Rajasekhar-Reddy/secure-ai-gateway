"""Guards on the PII evaluation: the dataset is reproducible and well-formed, known-gap labels stay true,
and detector quality doesn't silently regress below the measured numbers."""
from evals.pii_data import generate, generate_disguised, generate_glued
from evals.pii_eval import evaluate, evaluate_disguised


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


def test_glued_secrets_floor():
    assert generate_glued() == generate_glued()
    r = evaluate(generate_glued())
    for t in ("private_key", "aws_access_key", "github_token", "jwt"):
        assert r["per_type"][t]["recall"] == 1.0 and r["per_type"][t]["fp"] == 0
    assert r["expected_misses"]["api_key"] == {"samples": 40, "detected_anyway": 0}
    assert r["per_type"]["api_key"]["tp"] >= 198     # a key without a digit or a capital is missed
    assert {g for g, v in r["negatives"].items() if v["flagged"]} == {"sk_words_vendor_prefix_capital_digit"}


def test_disguised_values_floor():
    assert generate_disguised(per_type=20) == generate_disguised(per_type=20)
    r = evaluate_disguised(generate_disguised())
    assert all(v["recall"] == 1.0 for v in (*r["per_type"].values(), *r["per_disguise"].values()))
    a = r["whole_answers"]
    assert (a["recall"], a["changed"], a["replaced_whole"]) == (1.0, 2, 0)
    # Four groups of four digits, two spaces apart, are how some people write a card number.
    assert {g: v["flagged"] for g, v in r["negatives"].items() if v["flagged"]} == {"columns_of_4_by_4": 2}


def test_injection_eval_on_committed_data():
    """Runs once the deepset files are committed (python -m evals.fetch_injection_data)."""
    import pytest
    from evals.injection_eval import DATA, evaluate
    if not (DATA / "test.jsonl").exists():
        pytest.skip("deepset data not downloaded")
    r, train, test = evaluate(0.5)
    assert (len(train), len(test)) == (546, 116)
    # Floors from the 20 Dec measurement (test recall 28.3%, no false positives on deepset's benign rows).
    assert r["test"]["recall"] >= 0.28 and r["test"]["fpr"] == 0 and r["train"]["fpr"] == 0
    assert r["benign_set"]["fpr"] <= 0.05
