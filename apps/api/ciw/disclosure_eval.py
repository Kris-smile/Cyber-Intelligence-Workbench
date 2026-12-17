"""Evaluate versioned advisory excerpts with the deployed disclosure prompt, outside the workbench DB."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ciw import ai_model
from ciw.china_import import NATIVE_IDS, official_article
from ciw.disclosure import advisory_url
from ciw.disclosure_eval_metrics import summarize, time_summary
from ciw.disclosure_excerpts import eligible_statement


DEFAULT_CASES = Path(__file__).resolve().parents[1] / "evaluation" / "disclosure_cases.json"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Label(Strict):
    kind: Literal["unknown", "poc", "exp"]
    status: Literal["unknown", "public", "reported", "withdrawn"]

    @model_validator(mode="after")
    def check_unknown(self):
        if self.status == "unknown" and self.kind != "unknown":
            raise ValueError("an unknown disclosure has no confirmed kind")
        return self


class Case(Strict):
    case_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,100}$")
    record_key: str
    source_key: Literal["cve_program", "cnvd", "cnnvd"]
    source_url: str
    locator: Literal["snapshot_field", "bulletin_summary", "bulletin_body"]
    value: str
    label: Label
    label_origin: Literal["reviewed_import", "provisional"]
    rule_observations: list[Label]

    @model_validator(mode="after")
    def check_evidence(self):
        if self.source_key == "cve_program":
            valid = (self.source_url == advisory_url(self.source_key, self.record_key)
                     and self.locator == "snapshot_field")
        else:
            valid = (NATIVE_IDS[self.source_key].fullmatch(self.record_key)
                     and official_article(self.source_key, self.source_url, self.record_key)
                     and self.locator in {"bulletin_summary", "bulletin_body"})
        if not valid or not eligible_statement(self.value):
            raise ValueError("invalid bulletin identity, locator or eligible statement")
        return self

    def evidence(self):
        # Offline snapshot IDs bind the source and literal excerpt, independently of case labels.
        binding = json.dumps([self.source_key, self.record_key, self.source_url, self.locator, self.value],
                             ensure_ascii=False, separators=(",", ":"))
        snapshot = str(uuid5(NAMESPACE_URL, binding))
        excerpt = hashlib.sha256(f"{snapshot}|{self.locator}|{self.value}".encode()).hexdigest()
        return {"id": excerpt, "field": "disclosure_excerpt", "snapshot_id": snapshot,
                "source_key": self.source_key, "locator": self.locator, "value": self.value}


class Dataset(Strict):
    version: Literal["1"]
    cases: list[Case] = Field(min_length=1, max_length=30)

    @model_validator(mode="after")
    def distinct_cases(self):
        if len({c.case_id for c in self.cases}) != len(self.cases) or len({
            c.evidence()["id"] for c in self.cases
        }) != len(self.cases):
            raise ValueError("duplicate case or evidence")
        return self


class HumanLabel(Label):
    review_seconds: float = Field(ge=0)


class HumanReview(Strict):
    dataset_sha256: str
    reviewer: str = Field(min_length=1, max_length=120)
    labels: dict[str, HumanLabel]
    run_sha256: str | None = None


def load_cases(path):
    raw = path.read_bytes()
    return Dataset.model_validate_json(raw), hashlib.sha256(raw).hexdigest()


def save_json(path, value, *, exclusive=False):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        try:
            json.dump(value, tmp, ensure_ascii=False, indent=2, allow_nan=False)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
            if exclusive:
                os.link(tmp.name, path)
            else:
                os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


@contextmanager
def review_lock(output):
    # Lock a stable sibling inode: saves atomically replace the review file itself.
    with output.with_name(output.name + ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another reviewer has this output open") from None
        yield


def run_cases(dataset, profile):
    outcomes = {}
    for case in dataset.cases:
        started = time.monotonic()
        diagnostics = {}
        output = usage = error = None
        try:
            output, usage, _ = ai_model.invoke(profile, "disclosure_suggestion", [case.evidence()],
                api_key=os.getenv("CIW_EVAL_API_KEY"), diagnostics=diagnostics)
        except ai_model.ModelError as exc:
            error = exc.code
        outcomes[case.case_id] = {"output": output, "usage": usage, "error": error,
                                  "fallback": diagnostics.get("fallback"),
                                  "elapsed_seconds": round(time.monotonic() - started, 4)}
    return outcomes


def evaluate(dataset, digest, run, reviews, input_price, output_price, *, assisted=None, run_hash=None):
    keys = {case.case_id for case in dataset.cases}
    if run["dataset_sha256"] != digest or set(run["outcomes"]) != keys:
        raise ValueError("run does not match the selected dataset")
    for book in (reviews, assisted):
        if book and (book.dataset_sha256 != digest or book.labels.keys() - keys):
            raise ValueError("human records do not match the selected dataset")
    if reviews and reviews.run_sha256 is not None:
        raise ValueError("assisted judgments cannot be used as blind reference labels")
    if assisted and (not run_hash or assisted.run_sha256 != run_hash):
        raise ValueError("review timings do not match the selected model run")
    rows = []
    for case in dataset.cases:
        response = run["outcomes"][case.case_id]
        output = response["output"]
        if output is not None:
            # Revalidate imported results before scoring an offline run.
            output = ai_model.validate_suggestion(json.dumps(output), [case.evidence()])
        human = reviews.labels.get(case.case_id) if reviews else None
        timed = assisted.labels.get(case.case_id) if assisted else None
        rows.append({"case_id": case.case_id, "label_origin": "human" if human else case.label_origin,
                     "label": (human or case.label).model_dump(include={"kind", "status"}),
                     "rule_observations": [r.model_dump() for r in case.rule_observations],
                     "model": {k: output[k] for k in ("kind", "status")} if output else None,
                     "elapsed_seconds": response["elapsed_seconds"], "usage": response["usage"],
                     "label_seconds": human.review_seconds if human else None,
                     "review_seconds": timed.review_seconds if timed else None, "error": response["error"]})
    metrics = summarize(rows, input_price, output_price)
    metrics["blind_label_seconds"] = time_summary(rows, "label_seconds")
    metrics["validation_fallbacks"] = dict(Counter(outcome["fallback"] for outcome in run["outcomes"].values()
                                                  if outcome["fallback"]))
    metrics["validated_suggestions"] = sum(outcome["output"] is not None and not outcome["fallback"]
                                          for outcome in run["outcomes"].values())
    return metrics


def review_cases(dataset, digest, output, reviewer, run=None, run_hash=None):
    book = HumanReview(dataset_sha256=digest, reviewer=reviewer, labels={}, run_sha256=run_hash)
    if output.exists():
        book = HumanReview.model_validate_json(output.read_bytes())
        if (book.dataset_sha256 != digest or book.reviewer != reviewer or book.run_sha256 != run_hash
                or book.labels.keys() - {c.case_id for c in dataset.cases}):
            raise ValueError("the existing review belongs to another dataset or reviewer")
    for case in dataset.cases:
        if case.case_id in book.labels:
            continue
        print(f"\n{case.record_key} · {case.locator}\n{case.source_url}\n{case.value}", flush=True)
        if run:
            outcome = run["outcomes"][case.case_id]
            if outcome["error"]:
                print(f"运行失败 · {outcome['error']}", flush=True)
            else:
                suggestion = outcome["output"]
                print(f"模型建议 {suggestion['kind']} / {suggestion['status']} · 引文 {suggestion['quote']!r}",
                      flush=True)
        start = time.monotonic()
        while True:
            answer = input("类型 poc/exp/unknown 和状态 public/reported/withdrawn/unknown（空格分隔，q 保存退出）> ").strip()
            if answer == "q":
                return
            try:
                kind, status = answer.split()
                label = HumanLabel(kind=kind, status=status, review_seconds=round(time.monotonic() - start, 3))
                break
            except ValueError:
                print("请使用列出的类型与状态。状态未知时类型也填 unknown。")
        book.labels[case.case_id] = label
        save_json(output, book.model_dump())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_CASES)
    subs = parser.add_subparsers(dest="command", required=True)
    run_parser = subs.add_parser("run", help="send only eligible statements to the explicitly selected endpoint")
    run_parser.add_argument("--endpoint", required=True)
    run_parser.add_argument("--model", required=True)
    run_parser.add_argument("--output", required=True, type=Path)
    reviewer = subs.add_parser("review", help="time blind labeling, or time assisted review of a saved run")
    reviewer.add_argument("--reviewer", required=True)
    reviewer.add_argument("--output", required=True, type=Path)
    reviewer.add_argument("--show-run", type=Path, help="show model answers; these judgments are not gold labels")
    score = subs.add_parser("score", help="re-score a saved run offline")
    score.add_argument("--run", required=True, type=Path)
    score.add_argument("--reviews", type=Path)
    score.add_argument("--timings", type=Path, help="assisted review recorded using --show-run")
    score.add_argument("--input-price", type=Decimal)
    score.add_argument("--output-price", type=Decimal)
    args = parser.parse_args()
    try:
        dataset, digest = load_cases(args.dataset)
        if args.command == "review":
            run = run_hash = None
            if args.show_run:
                raw = args.show_run.read_bytes()
                run, run_hash = json.loads(raw), hashlib.sha256(raw).hexdigest()
                evaluate(dataset, digest, run, None, None, None)
            with review_lock(args.output):
                review_cases(dataset, digest, args.output, args.reviewer.strip(), run, run_hash)
            return
        if args.command == "run":
            profile = ai_model.validated_profile(args.endpoint, args.model)
            if not profile:
                parser.error("invalid chat-completions endpoint or model ID")
            if args.output.exists():
                parser.error("choose a new output path to preserve the prior run")
            report = {"version": "1", "dataset_sha256": digest, "model": args.model,
                      "profile_version": profile.public()["config_version"],
                      "prompt_version": ai_model.prompt_version("disclosure_suggestion"),
                      "started_at": datetime.now(UTC).isoformat(), "outcomes": run_cases(dataset, profile)}
            save_json(args.output, report, exclusive=True)
            print(f"Saved {len(report['outcomes'])} outcomes to {args.output}")
        else:
            if (args.input_price is None) != (args.output_price is None):
                parser.error("supply both prices in the same currency per million tokens")
            reviews = HumanReview.model_validate_json(args.reviews.read_bytes()) if args.reviews else None
            assisted = HumanReview.model_validate_json(args.timings.read_bytes()) if args.timings else None
            raw = args.run.read_bytes()
            metrics = evaluate(dataset, digest, json.loads(raw), reviews, args.input_price, args.output_price,
                               assisted=assisted, run_hash=hashlib.sha256(raw).hexdigest())
            print(json.dumps(metrics, ensure_ascii=False, indent=2, allow_nan=False))
    except (OSError, KeyError, TypeError, ValueError, ai_model.ModelError) as exc:
        parser.exit(2, f"Evaluation failed: {exc}\n")


if __name__ == "__main__":
    main()
