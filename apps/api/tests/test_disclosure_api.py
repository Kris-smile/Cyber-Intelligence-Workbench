from datetime import timedelta
from uuid import UUID, uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

from ciw import ai_api, ai_jobs, ai_model, auth, china_api, intel_api, research_export, research_library
from ciw.ai_schema import ai_runs
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.disclosure_review import backfill_batch
from ciw.intel_schema import disclosure_snapshot_reviews, source_records, vulnerabilities
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app as workbench
from ciw.research_schema import research_results, research_tasks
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
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, research_tasks,
                                                research_results, audit_events))
        conn.execute(users.insert().values(id=actor, role="analyst", active=True, login_key="reader", password_hash="unused"))
        import_advisories(conn, [origin, other])
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Synthetic", "/title")),)))
        conn.execute(research_tasks.insert().values(id=uuid4(), vulnerability_id=conn.scalar(select(vulnerabilities.c.id)),
            owner_id=actor, title="Fixture", objective="Check"))
        snap = conn.scalar(select(source_records.c.current_snapshot_id).where(source_records.c.external_key == origin.native_id))
    for service in (intel_api, china_api, ai_api, research_library, research_export):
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
        def check_reports(available):
            for path in (china_path, intl_path, f"china/advisories/{other.native_id}"):
                assert data(path)["research_report_available"] is available
                response = client.get(f"/api/v1/{path}/research-report.md")
                if available:
                    assert response.is_success and "人工审核" in response.text
                else:
                    assert response.status_code == 404 and response.json()["error"]["code"] == "research_report_unavailable"
            entry, = data("research-library")["items"]
            assert entry["research_report_available"] is available
            assert bool(data("public-artifacts/catalog")) is available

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
        assert data("public-artifacts/catalog") == []
        for path in (china_path, intl_path, f"china/advisories/{other.native_id}"):
            assert data(path)["pending_report_review"] == {"run_id": run["id"], "snapshot_id": str(snap)}
        check_reports(False)
        decisions = f"ai-runs/{run['id']}/reviews"
        accepted = post(decisions, {"decision": "accepted"})
        check_reports(True)
        observation, = data(intl_path)["disclosure_evidence"]
        assert observation["attribution"] == "analyst_review" and observation["reviewed_by"] == "reader"
        assert observation["review_id"] == accepted["id"] and observation["snapshot_id"] == str(snap)
        assert observation["source_url"] == origin.canonical_url and observation["evidence_location"] == "bulletin_body"
        assert data(china_path)["disclosure_evidence"] == [observation]
        assert data(f"china/advisories/{other.native_id}")["disclosure_evidence"] == []
        assert data(snapshot_path)["analyst_observations"] == [observation]
        public_row, = data("public-artifacts/catalog")
        assert public_row["cve_id"] == CVE and public_row["native_id"] == origin.native_id
        assert public_row["observations"] == [observation]
        assert data(snapshot_path)["disclosure_review"]["observations"] == []
        post(decisions, {"decision": "needs_changes"})
        assert data(china_path)["pending_report_review"] is None
        check_reports(False)
        post(decisions, {"decision": "accepted"})
        observation, = data(intl_path)["disclosure_evidence"]
        check_reports(True)
        with db.begin() as conn:
            import_advisories(conn, [fixture_advisory(cve_id=CVE, source_updated_at="2099-02-01T10:00:00Z")])
        assert data(china_path)["disclosure_evidence"] == data(intl_path)["disclosure_evidence"] == []
        assert data("public-artifacts/catalog") == []
        history = data(china_path)["history"]
        assert next(s for s in history if s["snapshot_id"] == str(snap))["disclosure_evidence"] == [observation]
        post(decisions, {"decision": "needs_changes"})
        assert data(snapshot_path)["analyst_observations"] == []
        assert len(data(f"ai-runs/{run['id']}")["reviews"]) == 4


def test_public_poc_catalog_paginates_only_current_explicit_sources(db, monkeypatch):
    def claim(cve, kind, status):
        return Claim(cve, "public_disclosure", {
            "identity_key": f"nvd:{cve}:{kind}", "kind": kind, "status": status,
            "reference_platforms": ["github"],
        }, "/references")

    def advisory(number, kind, status):
        cve = f"CVE-2099-{number}"
        return record(cve, START, claim(cve, kind, status))

    native = fixture_advisory(disclosures=[{"kind": "poc", "status": "public"}])
    with db.begin() as conn:
        china_advisory_snapshots.create(conn)
        audit_events.create(conn)
        import_advisories(conn, [native])
        ingest_batch(conn, "nvd", SourceBatch((
            record(CVE, START, claim(CVE, "poc", "public"), claim(CVE, "exp", "reported"),
                   Claim(CVE, "title", "Synthetic catalog title", "/title")),
            advisory(11111, "poc", "reported"), advisory(22222, "unknown", "public"),
            advisory(33333, "exp", "public"), advisory(44444, "poc", "public"),
            record("CVE-2099-44444", START + timedelta(days=1), claim("CVE-2099-44444", "poc", "withdrawn")),
        )))
    monkeypatch.setattr(intel_api, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    app = FastAPI()
    app.include_router(intel_api.router)
    app.dependency_overrides[auth.session] = lambda: ({"role": "analyst", "id": "fixture"}, "fixture")
    path = "/api/v1/public-artifacts/catalog"
    with TestClient(app) as client:
        def catalog(**params):
            response = client.get(path, params=params)
            assert response.status_code == 200, response.text
            return response.json()

        page1, page2 = catalog(page=1, limit=1), catalog(page=9, limit=1)
        assert page2["pagination"] == {"total": 2, "total_pages": 2, "page": 2, "page_size": 1}
        assert page1["data"][0]["snapshot_id"] != page2["data"][0]["snapshot_id"]
        row, = catalog(q="catalog title")["data"]
        assert row["catalog_cve"] == row["external_key"] == row["cve_id"] == CVE
        assert row["source_url"] == f"https://nvd.nist.gov/vuln/detail/{CVE}"
        assert [(x["kind"], x["status"]) for x in row["observations"]] == [("exp", "reported"), ("poc", "public")]
        assert row["observations"][1]["reference_platforms"] == ["github"]
        assert row["checked_at"] and row["fetched_at"]
        bulletin, = catalog(q=native.native_id)["data"]
        assert bulletin["cve_id"] is None and bulletin["native_id"] == native.native_id
        assert bulletin["source_url"] == native.canonical_url
        assert catalog(q="CVE-2099-44444")["pagination"]["total"] == 0
        with db.begin() as conn:
            conn.execute(update(source_records).where(source_records.c.external_key == CVE).values(active=False))
        assert catalog(q=CVE)["data"] == []
