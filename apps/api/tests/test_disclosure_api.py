from datetime import timedelta
from uuid import UUID, uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

from ciw import ai_api, ai_jobs, ai_model, auth, china_api, intel_api
from ciw.ai_schema import ai_runs
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.disclosure_review import backfill_batch
from ciw.intel_schema import disclosure_snapshot_reviews, source_records
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app as workbench
from ciw.schema import audit_events, jobs, users
from test_ai_analysis import cfg
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


def test_review_provenance_across_editions_and_immutable_snapshots(db, monkeypatch):
    cnvd = fixture_advisory(cve_id=CVE, disclosures=[{"kind": "poc", "status": "public",
                                                      "evidence_location": "bulletin_body"}])
    cna = record(CVE, START, Claim(CVE, "public_disclosure", {
        "identity_key": f"cve_program:{CVE}:disclosure", "kind": "unknown", "status": "reported",
    }, "/disclosure_status"))
    current = select(source_records.c.current_snapshot_id).where(source_records.c.external_key == CVE)
    with db.begin() as conn:
        china_advisory_snapshots.create(conn)
        audit_events.create(conn)
        import_advisories(conn, [cnvd])
        ingest_batch(conn, "cve_program", SourceBatch((cna,)))
        older = conn.scalar(current)
        conn.execute(delete(disclosure_snapshot_reviews).where(disclosure_snapshot_reviews.c.snapshot_id == older))

    app = FastAPI()
    app.include_router(intel_api.router)
    app.include_router(china_api.router)
    monkeypatch.setattr(intel_api, "engine", lambda: db)
    monkeypatch.setattr(china_api, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_args: None)
    base = "/api/v1"
    snap = f"{base}/source-snapshots"
    vulns = f"{base}/vulnerabilities"
    with TestClient(app) as client:
        assert client.get(f"{base}/disclosure-reviews/coverage").status_code == 401
        app.dependency_overrides[auth.session] = lambda: ({"role": "analyst", "id": "fixture"}, "fixture")
        assert client.get(f"{snap}/{older}").json()["data"]["disclosure_review"] is None
        evidence = client.get(vulns, params={"q": CVE}).json()["data"][0]["disclosure_evidence"]
        assert len(evidence) == 2
        unreviewed = next(item for item in evidence if item["source_key"] == "cve_program")
        assert unreviewed["evidence_location"] == "snapshot_field"
        assert unreviewed["fetched_at"] and unreviewed["checked_at"] is None
        with db.begin() as conn:
            assert backfill_batch(conn) == (1, 1)
        detail = client.get(f"{base}/china/advisories/{cnvd.native_id}").json()["data"]
        assert {item["evidence_location"] for item in detail["disclosure_evidence"]} == {"snapshot_field", "bulletin_body"}
        assert all(item["checked_at"] and item["parser_version"] == "1" for item in detail["disclosure_evidence"])
        assert [item["source_key"] for item in detail["history"][0]["disclosure_evidence"]] == ["cnvd"]

        revised = record(CVE, START + timedelta(days=1), Claim(CVE, "title", "Synthetic correction", "/title"))
        with db.begin() as conn:
            ingest_batch(conn, "cve_program", SourceBatch((revised,)))
            latest = conn.scalar(current)
        assert client.get(f"{snap}/{latest}").json()["data"]["disclosure_review"]["observations"] == []
        past = client.get(f"{snap}/{older}").json()["data"]["disclosure_review"]
        assert past["observations"] == [{"kind": "unknown", "status": "reported", "evidence_location": "snapshot_field"}]
        evidence = client.get(f"{vulns}/{CVE}").json()["data"]["disclosure_evidence"]
        assert [item["source_key"] for item in evidence] == ["cnvd"]
        coverage = client.get(f"{base}/disclosure-reviews/coverage").json()["data"]
        assert {row["source_key"]: (row["reviewed_snapshots"], row["total_snapshots"]) for row in coverage} == {
            "cve_program": (2, 2), "cnvd": (1, 1), "cnnvd": (0, 0),
            "nvd": (0, 0), "github_advisory": (0, 0), "osv": (0, 0),
        }


def test_confirmed_suggestion_follows_its_exact_snapshot_and_review(db, monkeypatch):
    actor = uuid4()
    quote = "公告称概念验证已公开。"
    origin = fixture_advisory(cve_id=CVE, disclosure_excerpt={"locator": "bulletin_body", "value": quote})
    other = fixture_advisory(native_id="CNVD-2099-00002", cve_id=CVE,
                             canonical_url="https://www.cnvd.org.cn/flaw/show/CNVD-2099-00002")
    with db.begin() as conn:
        china_advisory_snapshots.create(conn)
        audit_events.create(conn)
        conn.execute(users.insert().values(id=actor, role="analyst", active=True, login_key="reader", password_hash="unused"))
        import_advisories(conn, [origin, other])
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Synthetic", "/title")),)))
        snap = conn.scalar(select(source_records.c.current_snapshot_id).where(source_records.c.external_key == origin.native_id))
    for service in (intel_api, china_api, ai_api):
        monkeypatch.setattr(service, "engine", lambda: db)
    monkeypatch.setattr(ai_jobs, "engine", lambda: db)
    monkeypatch.setattr(ai_model, "settings", cfg)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(workbench.dependency_overrides, auth.session, lambda: ({"role": "analyst", "id": actor}, "fixture"))
    with TestClient(workbench) as client:
        def data(path):
            response = client.get(f"/api/v1/{path}")
            assert response.status_code == 200, response.text
            return response.json()["data"]

        def post(path, body):
            response = client.post(f"/api/v1/{path}", json=body, headers={"Idempotency-Key": uuid4().hex})
            assert response.is_success, response.text
            return response.json()["data"]

        snapshot_path = f"source-snapshots/{snap}"
        china_path = f"china/advisories/{origin.native_id}"
        intl_path = f"vulnerabilities/{CVE}"
        excerpt, = data(snapshot_path)["disclosure_excerpts"]
        assert excerpt["value"] == quote
        run = post("ai-runs", {"agent_key": "disclosure_suggestion", "model_profile_key": "workspace",
                               "snapshot_id": str(snap), "excerpt_id": excerpt["id"], "excerpt_consent": True})
        output = {"schema_version": "1", "snapshot_id": str(snap), "excerpt_id": excerpt["id"],
                  "kind": "poc", "status": "public", "quote": quote}
        # The worker/output contract is tested independently. Seed a completed synthetic run here.
        with db.begin() as conn:
            conn.execute(update(ai_runs).where(ai_runs.c.id == UUID(run["id"])).values(output=output))
            conn.execute(update(jobs).where(jobs.c.id == UUID(run["job_id"])).values(state="succeeded"))
        assert data(china_path)["disclosure_evidence"] == data(intl_path)["disclosure_evidence"] == []
        decisions = f"ai-runs/{run['id']}/reviews"
        accepted = post(decisions, {"decision": "accepted"})
        observation, = data(intl_path)["disclosure_evidence"]
        assert observation["attribution"] == "analyst_review" and observation["reviewed_by"] == "reader"
        assert observation["review_id"] == accepted["id"] and observation["snapshot_id"] == str(snap)
        assert observation["source_url"] == origin.canonical_url and observation["evidence_location"] == "bulletin_body"
        assert data(china_path)["disclosure_evidence"] == [observation]
        assert data(f"china/advisories/{other.native_id}")["disclosure_evidence"] == []
        assert data(snapshot_path)["analyst_observations"] == [observation]
        assert data(snapshot_path)["disclosure_review"]["observations"] == []
        with db.begin() as conn:
            import_advisories(conn, [fixture_advisory(cve_id=CVE, source_updated_at="2099-02-01T10:00:00Z")])
        assert data(china_path)["disclosure_evidence"] == data(intl_path)["disclosure_evidence"] == []
        history = data(china_path)["history"]
        assert next(s for s in history if s["snapshot_id"] == str(snap))["disclosure_evidence"] == [observation]
        post(decisions, {"decision": "needs_changes"})
        assert data(snapshot_path)["analyst_observations"] == []
        assert len(data(f"ai-runs/{run['id']}")["reviews"]) == 2
