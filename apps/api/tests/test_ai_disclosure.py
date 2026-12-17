"""Grounding and review of advisory metadata using synthetic local fixtures."""
from datetime import UTC, datetime
import json
import os
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, update

from ciw import ai_model, auth
from ciw.ai_api import Submission
from ciw.config import engine
from ciw.disclosure_excerpts import get_excerpts
from ciw.intel_schema import source_records
from ciw.intel_store import Claim, SourceBatch, SourceRecord, ingest_batch
from ciw.main import app
from ciw.schema import jobs, users
from ciw.tasks import run_job
from test_ai_analysis import cfg


def suggestion(excerpt):
    return {"schema_version": "1", "snapshot_id": excerpt["snapshot_id"], "excerpt_id": excerpt["id"],
            "quote": excerpt["value"], "kind": "poc", "status": "reported"}


@pytest.mark.parametrize("change", [
    {"excerpt_consent": False}, {"excerpt_id": None}, {"snapshot_id": None}, {"artifact_revision_id": uuid4()},
    {"vulnerability_revision_id": uuid4()}, {"redacted_excerpt": "user-supplied text"},
])
def test_suggestion_only_accepts_an_existing_selected_excerpt(change):
    body = {"agent_key": "disclosure_suggestion", "model_profile_key": "workspace", "snapshot_id": uuid4(),
            "excerpt_consent": True, "excerpt_id": "a" * 64}
    with pytest.raises(ValueError):
        Submission.model_validate({**body, **change})


def test_disclosure_output_requires_exact_local_evidence_and_refusals_are_reviewable():
    excerpt = {"id": "S1", "field": "disclosure_excerpt", "snapshot_id": str(uuid4()),
               "value": "A proof of concept has been reported."}
    valid = suggestion(excerpt)
    assert ai_model.validate_suggestion(json.dumps(valid), [excerpt]) == valid
    empty = {**valid, "quote": "", "kind": "unknown", "status": "unknown"}
    for change in ({"snapshot_id": str(uuid4())}, {"excerpt_id": "S2"}, {"quote": "published"},
                   {"quote": ""}, {"status": "unknown"}, {"command": "untrusted text"}):
        value = json.dumps({**valid, **change})
        with pytest.raises(ai_model.ModelError):
            ai_model.validate_suggestion(value, [excerpt])
        assert ai_model.suggestion_from_choice({"finish_reason": "stop", "message": {"content": value}}, [excerpt]) == empty
    refused = {"finish_reason": "stop", "message": {"refusal": "provider text"}}
    assert ai_model.suggestion_from_choice(refused, [excerpt]) == empty
    assert ai_model.suggestion_from_choice({"finish_reason": "content_filter"}, [excerpt]) == empty


@pytest.mark.skipif(not os.getenv("CIW_TEST_INTEL_API"), reason="requires an isolated migrated test database")
def test_suggestion_queue_scopes_reviews_and_forbids_accepting_unknown(monkeypatch):
    actor = uuid4()
    cve = f"CVE-2099-{actor.int % 10**12 + 10000}"
    value = "A proof of concept has been reported."
    with engine().begin() as con:
        con.execute(users.insert().values(id=actor, role="analyst", login_key=f"fixture-{actor.hex}",
                                          active=True, password_hash="unused"))
        src = SourceRecord(cve, f"https://www.cve.org/CVERecord?id={cve}", b"synthetic queue fixture",
                           (Claim(cve, "description", value, "/description"),), datetime.now(UTC))
        ingest_batch(con, "cve_program", SourceBatch((src,)))
        snapshot = con.scalar(select(source_records.c.current_snapshot_id).where(source_records.c.external_key == cve))
        excerpt, = get_excerpts(con, snapshot)
    app.dependency_overrides[auth.session] = lambda: ({"id": actor, "role": "analyst"}, "fixture")
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setattr(ai_model, "settings", cfg)
    body = {"agent_key": "disclosure_suggestion", "model_profile_key": "workspace", "snapshot_id": str(snapshot),
            "excerpt_id": excerpt["id"], "excerpt_consent": True}
    runs = "/api/v1/ai-runs"
    pending = {"agent_key": "disclosure_suggestion", "review_status": "pending"}
    answer = suggestion(excerpt)

    def invoke(_profile, agent_key, evidence):
        assert agent_key == body["agent_key"] and evidence == [excerpt]
        return ai_model.validate_suggestion(json.dumps(answer), evidence), {"total_tokens": 21}, None

    def key():
        return {"Idempotency-Key": uuid4().hex}

    monkeypatch.setattr(ai_model, "invoke", invoke)
    try:
        with TestClient(app) as client:
            assert client.post(runs, json={**body, "excerpt_id": "bad"}, headers=key()).status_code == 409
            paths = []
            for status in ("reported", "unknown"):
                answer["status"] = status
                if status == "unknown":
                    answer.update(kind="unknown", quote="")
                headers = key()
                reply = client.post(runs, json=body, headers=headers)
                assert reply.status_code == 202, reply.text
                assert client.post(runs, json=body, headers=headers).json() == reply.json()
                item = reply.json()["data"]
                paths.append(f"{runs}/{item['id']}")
                with engine().begin() as con:
                    con.execute(update(jobs).where(jobs.c.id == UUID(item["job_id"])).values(state="dispatched"))
                run_job.run(item["job_id"])
                detail = client.get(paths[-1]).json()["data"]
                assert detail["review_status"] == "pending" and detail["output"] == answer
                assert detail["inputs"] == [excerpt] and detail["snapshot_id"] == str(snapshot)
                assert detail["usage"]["total_tokens"] == 21

            first_page = client.get(runs, params={**pending, "limit": 1}).json()
            assert first_page["next_cursor"]
            assert client.get(runs, params={"cursor": first_page["next_cursor"]}).status_code == 400
            monkeypatch.setattr(ai_model, "settings", lambda: cfg(ai_enabled=False))
            assert client.post(paths[1] + "/reviews", json={"decision": "accepted"}, headers=key()).status_code == 409
            for path, decision in ((paths[1], "needs_changes"), (paths[0], "accepted"), (paths[0], "rejected")):
                assert client.post(path + "/reviews", json={"decision": decision}, headers=key()).status_code == 201
                assert client.get(path).json()["data"]["review_status"] == decision
            mine = [row for row in client.get(runs, params=pending).json()["data"] if row["snapshot_id"] == str(snapshot)]
            assert mine == []
    finally:
        app.dependency_overrides.pop(auth.session, None)
