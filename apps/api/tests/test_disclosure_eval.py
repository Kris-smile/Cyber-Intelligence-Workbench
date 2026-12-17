import json

import pytest

from ciw import ai_model, disclosure_eval as ev


def test_offline_payload_uses_only_snapshot_and_original_statement(monkeypatch):
    dataset, digest = ev.load_cases(ev.DEFAULT_CASES)
    profile = ai_model.validated_profile("http://127.0.0.1:8001/v1/chat/completions", "test")
    assert profile
    assert ai_model.validated_profile("http://example.invalid/v1/chat/completions", "test") is None
    monkeypatch.delenv("CIW_EVAL_API_KEY", raising=False)

    def invoke(profile_, agent, evidence, *, api_key, diagnostics):
        item, = evidence
        assert api_key is None and agent == "disclosure_suggestion"
        assert set(item) == {"id", "source_key", "snapshot_id", "field", "locator", "value"}
        return ai_model.suggestion_from_choice(
            {"finish_reason": "stop", "message": {"content": "{}"}}, evidence, diagnostics=diagnostics
        ), {}, None

    monkeypatch.setattr(ai_model, "invoke", invoke)
    run = {"dataset_sha256": digest, "outcomes": ev.run_cases(dataset, profile)}
    scores = ev.evaluate(dataset, digest, run, None, None, None)
    assert scores["validation_fallbacks"] == {"model_invalid_output": len(dataset.cases)}
    assert scores["validated_suggestions"] == 0
    assert scores["cost"]["estimated_total"] is None
    other = dict(run, dataset_sha256="wrong")
    with pytest.raises(ValueError, match="dataset"):
        ev.evaluate(dataset, digest, other, None, None, None)


def test_blind_and_assisted_review_are_bound_to_distinct_evidence(tmp_path, monkeypatch):
    full, digest = ev.load_cases(ev.DEFAULT_CASES)
    dataset = ev.Dataset(version="1", cases=full.cases[:2])
    output = tmp_path / "labels.json"
    answers = iter(["poc public", "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    ev.review_cases(dataset, digest, output, "test reviewer")
    book = ev.HumanReview.model_validate_json(output.read_bytes())
    assert list(book.labels) == [dataset.cases[0].case_id]
    with pytest.raises(ValueError, match="existing review"):
        ev.review_cases(dataset, "changed", output, "test reviewer")
    answers = iter(["unknown public"])
    ev.review_cases(dataset, digest, output, "test reviewer")
    assert len(json.loads(output.read_text())["labels"]) == 2
    with pytest.raises(FileExistsError):
        ev.save_json(output, {}, exclusive=True)
    with ev.review_lock(output), pytest.raises(ValueError, match="another reviewer"):
        with ev.review_lock(output):
            pass
    run = {"dataset_sha256": digest, "outcomes": {c.case_id: {
        "output": None, "usage": None, "error": "model_result_unknown", "elapsed_seconds": 1, "fallback": None
    } for c in dataset.cases}}
    timed = book.model_copy(update={"run_sha256": "modelrun"})
    with pytest.raises(ValueError, match="blind"):
        ev.evaluate(dataset, digest, run, timed, None, None)
    with pytest.raises(ValueError, match="timings"):
        ev.evaluate(dataset, digest, run, None, None, None, assisted=timed, run_hash="other")
    metrics = ev.evaluate(dataset, digest, run, None, None, None, assisted=timed, run_hash="modelrun")
    assert metrics["blind_label_seconds"]["measured_cases"] == 0
    assert metrics["human_review_seconds"]["measured_cases"] == 1
    assert metrics["by_label_origin"]["human"]["cases"] == 0
