from decimal import Decimal
import json

import pytest

from ciw.disclosure_eval_metrics import summarize


PUBLIC = {"kind": "poc", "status": "public"}
REPORTED = {"kind": "exp", "status": "reported"}
WITHDRAWN = {"kind": "exp", "status": "withdrawn"}
UNKNOWN = {"kind": "unknown", "status": "unknown"}


def case(key, label, rules, model, **fields):
    return {"case_id": key, "label": label, "rule_observations": rules, "model": model, "error": None,
            "label_origin": "human", "usage": None, "review_seconds": None, "elapsed_seconds": None, **fields}


def test_pairing_failures_abstentions_and_provenance():
    report = summarize([
        case("miss", PUBLIC, [PUBLIC, PUBLIC], UNKNOWN),
        case("false-alarm", UNKNOWN, [], REPORTED),
        case("withdrawal", WITHDRAWN, [REPORTED, WITHDRAWN], WITHDRAWN),
        case("reported", REPORTED, [REPORTED, {"kind": "poc", "status": "reported"}], REPORTED),
        case("offline", PUBLIC, [PUBLIC], None, error="provider_unavailable"),
        case("unattempted", PUBLIC, [], None),
        case("reference", PUBLIC, [PUBLIC], PUBLIC, label_origin="reviewed_import"),
        case("draft", UNKNOWN, [], UNKNOWN, label_origin="provisional"),
    ])
    group = report["by_label_origin"]["human"]
    assert (group["cases"], group["paired_cases"], group["failures"], group["missing_model"]) == (6, 4, 1, 1)
    model = group["paired_model"]
    assert model["confusion"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert model["exact_match"] == {"numerator": 2, "denominator": 4, "ratio": .5}
    assert model["abstentions"] == 1
    rule = group["paired_rule"]
    assert rule["exact_match"]["numerator"] == 2
    assert rule["status_match"]["numerator"] == 3
    assert rule["multiple_distinct_predictions"] == 2
    assert rule["confusion"] == {"tp": 2, "fp": 1, "tn": 1, "fn": 0}
    assert group["rule_all"]["exact_match"]["denominator"] == 6
    assert report["by_label_origin"]["reviewed_import"]["cases"] == 1
    assert report["by_label_origin"]["provisional"]["paired_model"]["false_negative_rate"]["ratio"] is None


def test_partial_token_pricing_and_actual_human_timing():
    rows = [
        case("one", PUBLIC, [], PUBLIC, usage={"prompt_tokens": 200, "completion_tokens": 50}, elapsed_seconds=1.75),
        case("two", PUBLIC, [], PUBLIC, usage={"total_tokens": 40}, review_seconds=3.5),
        case("zero", PUBLIC, [], PUBLIC, usage={"prompt_tokens": 0, "completion_tokens": 0}),
        case("failed", PUBLIC, [], None, error="invalid_reply", elapsed_seconds=.25),
    ]
    report = summarize(rows, Decimal("5"), Decimal("10"))
    json.dumps(report, allow_nan=False)
    assert report["inference_seconds"] == {"measured_cases": 2, "missing_cases": 2, "sum": 2, "mean": 1}
    assert report["human_review_seconds"] == {"measured_cases": 1, "missing_cases": 3, "sum": 3.5, "mean": 3.5}
    assert report["usage"] == {
        "prompt_tokens": {"reported_cases": 2, "sum": 200},
        "completion_tokens": {"reported_cases": 2, "sum": 50},
        "total_tokens": {"reported_cases": 1, "sum": 40},
    }
    assert report["cost"]["priced_cases"] == report["cost"]["unpriced_cases"] == 2
    assert Decimal(report["cost"]["estimated_subtotal"]) == Decimal(".0015")
    assert Decimal(report["cost"]["estimated_mean_per_priced_case"]) == Decimal(".00075")
    assert report["cost"]["estimated_total"] is None
    assert summarize(rows[:1], 0, 0)["cost"]["estimated_total"] == "0"
    assert summarize(rows[:1], 5)["cost"]["estimated_subtotal"] is None
    assert summarize(rows[:1])["human_review_seconds"]["mean"] is None


def test_missing_observations_are_not_zero_or_perfect():
    report = summarize([])
    for key in ("inference_seconds", "human_review_seconds"):
        assert report[key]["sum"] is None and report[key]["mean"] is None
    assert report["cost"]["estimated_total"] is None
    assert report["by_label_origin"]["provisional"]["paired_model"]["exact_match"] == {
        "numerator": 0, "denominator": 0, "ratio": None,
    }
    with pytest.raises(ValueError, match="unique"):
        row = case("same", PUBLIC, [], PUBLIC)
        summarize([row, row])
