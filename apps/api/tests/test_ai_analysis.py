"""Analysis regressions use synthetic fixtures and an in-process model substitute."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from io import BytesIO
import json
import os
from types import SimpleNamespace
from urllib.error import HTTPError
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, update

from ciw import ai_model, auth
from ciw.ai_api import Submission
from ciw.ai_schema import ai_reviews, ai_runs
from ciw.config import engine
from ciw.intel_schema import artifact_revisions, vulnerability_revisions
from ciw.intel_store import Claim, SourceBatch, SourceRecord, ingest_batch
from ciw.main import app
from ciw.schema import jobs, users
from ciw.tasks import run_job


def cfg(**changes):
    return SimpleNamespace(**{"ai_enabled": True, "ai_model": "fixture", "ai_api_key": None,
        "ai_endpoint": "http://127.0.0.1:1111/v1/chat/completions", **changes})


def fixture_output(ref):
    return {
        "schema_version": "1", "summary": "已整理来源声明，待人工核验。",
        "findings": [{"kind": "inference", "statement": "需要核查本地组件版本。",
                      "evidence_ids": [ref], "confidence": "low"}],
        "defensive_actions": [{"action": "核对厂商补丁与缓解公告。", "evidence_ids": [ref]}],
        "unknowns": ["补丁部署情况待确认。"],
    }


@pytest.mark.parametrize("url", [
    "http://external.invalid/v1/chat/completions", "file:///tmp/chat/completions",
    "https://user@host.invalid/v1/chat/completions", "https://host.invalid/v1/chat/completions?k=1",
    "https://host.invalid:bad/v1/chat/completions", "https://host.invalid/other",
])
def test_endpoint_restrictions(monkeypatch, url):
    monkeypatch.setattr(ai_model, "settings", lambda: cfg(ai_endpoint=url))
    assert ai_model.current_profile() is None


@pytest.mark.parametrize("changes", [
    {"redacted_excerpt": "https://example.invalid/fixture"},
    {"redacted_excerpt": "password=example-secret"},
    {"redacted_excerpt": "a\n" * 21}, {"redacted_excerpt": "长" * 801},
    {"excerpt_consent": False}, {"artifact_revision_id": None}, {"vulnerability_revision_id": uuid4()},
    {"endpoint": "https://example.invalid"},
])
def test_review_requires_one_target_and_short_consented_input(changes):
    body = {"agent_key": "defensive_static_review", "model_profile_key": "workspace",
            "artifact_revision_id": uuid4(), "excerpt_consent": True, "redacted_excerpt": "return status"}
    with pytest.raises(ValueError):
        Submission.model_validate({**body, **changes})


def test_provider_output_contract():
    evidence = [{"id": "S1", "field": "title"}]
    value = fixture_output("S1")
    assert ai_model.validate_output(json.dumps(value), evidence) == value
    for changed in ({**value, "summary": "free form content"}, {**value, "tool_calls": []},
                    {**value, "schema_version": 1}, fixture_output("not-in-source")):
        with pytest.raises(ai_model.ModelError):
            ai_model.validate_output(json.dumps(changed), evidence)
    value["findings"][0].update(kind="source_claim", statement="来源提供了漏洞评分。")
    with pytest.raises(ai_model.ModelError, match="model_invalid_citation"):
        ai_model.validate_output(json.dumps(value), evidence)
    assert ai_model.validate_output(json.dumps(value), [{"id": "S1", "field": "cvss"}]) == value


def test_provider_transport_binds_evidence_and_disables_replay(monkeypatch):
    monkeypatch.setattr(ai_model, "settings", cfg)
    profile = ai_model.current_profile()
    evidence = [{"id": "S1", "field": "title", "value": "synthetic untrusted text"}]
    value = fixture_output("S1")
    body = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(value)}}],
                       "usage": {"completion_tokens": 15, "arbitrary": 9}}).encode()

    def open_request(req, timeout):
        assert timeout <= 30 and req.full_url == profile.endpoint
        request = json.loads(req.data)
        assert "tools" not in request and request["stream"] is False
        assert evidence[0]["value"] not in request["messages"][0]["content"]
        assert json.loads(request["messages"][1]["content"])["evidence"] == evidence
        response = BytesIO(body)
        response.headers = {"x-request-id": "fixture"}
        return response

    monkeypatch.setattr(ai_model, "build_opener", lambda *handlers: SimpleNamespace(open=open_request))
    assert ai_model.invoke(profile, "vulnerability_triage", evidence) == (value, {"completion_tokens": 15}, "fixture")
    for failure, code, retryable in [(TimeoutError(), "model_result_unknown", False),
            (HTTPError(profile.endpoint, 429, "", {}, None), "model_rate_limited", True),
            (HTTPError(profile.endpoint, 502, "", {}, None), "model_result_unknown", False)]:
        def failed(*_args, **_kwargs):
            raise failure
        monkeypatch.setattr(ai_model, "build_opener", lambda *handlers: SimpleNamespace(open=failed))
        with pytest.raises(ai_model.ModelError, match=code) as result:
            ai_model.invoke(profile, "vulnerability_triage", evidence)
        assert result.value.retryable is retryable


@pytest.mark.skipif(not os.getenv("CIW_TEST_INTEL_API"), reason="requires an isolated migrated test database")
def test_analysis_job_review_and_static_evidence(monkeypatch):
    actor = uuid4()
    now = datetime.now(UTC)
    # All identifiers and content are synthetic, using a fresh key for each invocation.
    cve = f"CVE-2099-{actor.int % 10**12 + 10000}"
    with engine().begin() as con:
        con.execute(users.insert().values(id=actor, role="analyst", login_key=f"fixture-{actor.hex}",
                                          active=True, password_hash="unused"))
        record = SourceRecord(cve, "https://example.invalid", b"synthetic analysis fixture", (
            Claim(cve, "title", "Synthetic fixed snapshot", "/title"),
            Claim(cve, "public_disclosure", {"identity_key": f"fixture:{actor.hex}", "kind": "unknown",
                                             "status": "reported"}, "/disclosure"),
        ), now)
        ingest_batch(con, "cve_program", SourceBatch((record,)))
        revision = con.scalar(select(vulnerability_revisions.c.id).where(
            vulnerability_revisions.c.title == "Synthetic fixed snapshot").order_by(
            vulnerability_revisions.c.created_at.desc()).limit(1))
        artifact = con.scalar(select(artifact_revisions.c.id).order_by(artifact_revisions.c.created_at.desc()).limit(1))
    user = {"role": "analyst", "id": actor}
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setattr(ai_model, "settings", lambda: cfg(ai_enabled=False))
    app.dependency_overrides[auth.session] = lambda: (user, "fixture")
    calls = []

    def fake_invoke(_profile, _agent, evidence):
        calls.append(evidence)
        return fixture_output(evidence[0]["id"]), {"total_tokens": 12}, "fixture-id"

    monkeypatch.setattr(ai_model, "invoke", fake_invoke)
    try:
        with TestClient(app) as client:
            body = {"agent_key": "vulnerability_triage", "model_profile_key": "workspace",
                    "vulnerability_revision_id": str(revision)}
            headers = {"Idempotency-Key": uuid4().hex}
            submit = lambda: client.post("/api/v1/ai-runs", json=body, headers=headers)
            assert client.get("/api/v1/model-profiles").json()["data"] == []
            assert submit().status_code == 409
            monkeypatch.setattr(ai_model, "settings", cfg)
            with ThreadPoolExecutor(max_workers=2) as pool:
                first, second = list(pool.map(lambda _: submit(), range(2)))
            assert second.json() == first.json() and first.status_code == 202, first.text
            run_id, job_id = first.json()["data"]["id"], first.json()["data"]["job_id"]
            path = f"/api/v1/ai-runs/{run_id}"
            reviews = f"{path}/reviews"
            note = {"decision": "accepted"}
            assert client.post(reviews, json=note, headers=headers).status_code == 409
            assert client.post("/api/v1/ai-runs", json={**body, "vulnerability_revision_id": str(uuid4())},
                               headers=headers).status_code == 409
            with engine().begin() as con:
                con.execute(update(jobs).where(jobs.c.id == UUID(job_id)).values(state="dispatched"))
            run_job.run(job_id)
            run_job.run(job_id)
            assert len(calls) == 1
            detail = client.get(path).json()["data"]
            assert detail["state"] == "succeeded" and detail["review_status"] == "pending"
            assert detail["inputs"] == calls[0] and detail["output"]["findings"][0]["kind"] == "inference"
            assert client.get("/api/v1/ai-runs").json()["data"]
            user["role"] = "viewer"
            assert client.post(reviews, json=note, headers=headers).status_code == 403
            user["role"] = "analyst"
            accepted = client.post(reviews, json=note, headers=headers)
            assert accepted.status_code == 201, accepted.text
            assert client.post(reviews, json=note, headers=headers).json() == accepted.json()
            assert client.post(reviews, json={"decision": "rejected"}, headers=headers).status_code == 409
            assert client.get(path).json()["data"]["review_status"] == "accepted"
            static = client.post("/api/v1/ai-runs", json={
                "agent_key": "defensive_static_review", "model_profile_key": "workspace",
                "artifact_revision_id": str(artifact), "redacted_excerpt": "hasAccess = checkPolicy(record)",
                "excerpt_consent": True}, headers={"Idempotency-Key": uuid4().hex})
            assert static.status_code == 202, static.text
            second_job = UUID(static.json()["data"]["job_id"])
            with engine().begin() as con:
                con.execute(update(jobs).where(jobs.c.id == second_job).values(state="dispatched"))
                # Simulate a worker dying after reserving the external call.
                con.execute(update(ai_runs).where(ai_runs.c.job_id == second_job).values(call_started_at=now))
            run_job.run(str(second_job))
            second_detail = client.get(f"/api/v1/ai-runs/{static.json()['data']['id']}").json()["data"]
            assert second_detail["state"] == "failed"
            assert second_detail["last_error_code"] == "model_result_unknown" and len(calls) == 1
            excerpt, = [i for i in second_detail["inputs"] if i["field"] == "excerpt"]
            assert excerpt["id"] == "excerpt-L1-1" and excerpt["value"].startswith("hasAccess")
            with engine().connect() as con:
                assert con.execute(select(ai_reviews.c.id).where(ai_reviews.c.ai_run_id == UUID(run_id))).one()
    finally:
        app.dependency_overrides.pop(auth.session, None)
