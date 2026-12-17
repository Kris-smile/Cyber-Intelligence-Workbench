"""Score excerpt classifications and summarize separately observed time and token usage."""

from decimal import Decimal
from math import isfinite


ORIGINS = ("human", "reviewed_import", "provisional")
POSITIVE = {"public", "reported"}


def fraction(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "ratio": numerator / denominator if denominator else None}


def classification_scores(rows, predictor):
    """Compare a single reference label with the distinct labels actually predicted."""
    exact = status_match = abstentions = multiple = 0
    confusion = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for row in rows:
        reference = row["label"]
        observations = row["rule_observations"] if predictor == "rule" else [row["model"]]
        predictions = {(item["kind"], item["status"]) for item in observations} or {("unknown", "unknown")}
        statuses = {status for _, status in predictions}
        exact += predictions == {(reference["kind"], reference["status"])}
        status_match += statuses == {reference["status"]}
        abstentions += statuses == {"unknown"}
        multiple += len(predictions) > 1

        # The binary question is whether any positive disclosure statement was produced.
        positive = bool(POSITIVE & statuses)
        reference_positive = reference["status"] in POSITIVE
        if reference_positive:
            confusion["tp" if positive else "fn"] += 1
        else:
            confusion["fp" if positive else "tn"] += 1
    return {
        "exact_match": fraction(exact, len(rows)), "status_match": fraction(status_match, len(rows)),
        "abstentions": abstentions, "multiple_distinct_predictions": multiple, "confusion": confusion,
        "false_positive_rate": fraction(confusion["fp"], confusion["fp"] + confusion["tn"]),
        "false_negative_rate": fraction(confusion["fn"], confusion["fn"] + confusion["tp"]),
    }


def group_scores(rows):
    paired = [row for row in rows if row["error"] is None and row["model"] is not None]
    failures = sum(row["error"] is not None for row in rows)
    return {
        "cases": len(rows), "failures": failures, "missing_model": len(rows) - len(paired) - failures,
        "rule_all": classification_scores(rows, "rule"), "paired_cases": len(paired),
        "paired_rule": classification_scores(paired, "rule"), "paired_model": classification_scores(paired, "model"),
    }


def time_summary(rows, field):
    times = [row[field] for row in rows if row[field] is not None]
    if any(type(value) not in (float, int) or not isfinite(value) or value < 0 for value in times):
        raise ValueError(f"invalid {field}")
    return {"measured_cases": len(times), "missing_cases": len(rows) - len(times),
            "sum": sum(times) if times else None, "mean": sum(times) / len(times) if times else None}


def price_per_million(value):
    if value is None:
        return None
    value = Decimal(str(value))
    if not value.is_finite() or value < 0:
        raise ValueError("prices must be finite and nonnegative")
    return value


def usage_and_cost(rows, input_price, output_price):
    input_price, output_price = price_per_million(input_price), price_per_million(output_price)
    counters = {key: [] for key in ("prompt_tokens", "completion_tokens", "total_tokens")}
    costs = []
    for row in rows:
        usage = row["usage"] or {}
        for key, values in counters.items():
            value = usage.get(key)
            if value is not None:
                if type(value) is not int or value < 0:
                    raise ValueError(f"invalid {key}")
                values.append(value)
        if (input_price is not None and output_price is not None and
                usage.get("prompt_tokens") is not None and usage.get("completion_tokens") is not None):
            costs.append((input_price * usage["prompt_tokens"] + output_price * usage["completion_tokens"])
                         / Decimal(1_000_000))
    estimate = sum(costs)
    return {
        "usage": {key: {"reported_cases": len(values), "sum": sum(values) if values else None}
                  for key, values in counters.items()},
        "cost": {
            "input_price_per_million": str(input_price) if input_price is not None else None,
            "output_price_per_million": str(output_price) if output_price is not None else None,
            "priced_cases": len(costs), "unpriced_cases": len(rows) - len(costs),
            "estimated_subtotal": format(estimate, "f") if costs else None,
            "estimated_mean_per_priced_case": format(estimate / len(costs), "f") if costs else None,
            "estimated_total": format(estimate, "f") if costs and len(costs) == len(rows) else None,
        },
    }


def summarize(rows, input_price=None, output_price=None):
    """Keep each label origin separate. Missing observations retain null metrics.

    Prices refer to input and output tokens per million in the same caller-defined
    currency. Estimates cover recorded provider usage only. Measured reviewer time
    is supplied separately from model latency.
    """
    rows = list(rows)
    if len({row["case_id"] for row in rows}) != len(rows):
        raise ValueError("case IDs must be unique")
    if any(row["label_origin"] not in ORIGINS for row in rows):
        raise ValueError("unrecognized label origin")
    return {
        "cases": len(rows),
        "by_label_origin": {origin: group_scores([row for row in rows if row["label_origin"] == origin])
                            for origin in ORIGINS},
        "inference_seconds": time_summary(rows, "elapsed_seconds"),
        "human_review_seconds": time_summary(rows, "review_seconds"),
        **usage_and_cost(rows, input_price, output_price),
    }
