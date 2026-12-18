"""Exports keep claimed impact, disclosure attribution and local outcomes distinct."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from ciw import auth, china_api, intel_api, research_export, research_library
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.intel_schema import source_records, vulnerabilities
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app
from ciw.research_schema import research_results, research_tasks
from ciw.schema import audit_events, users
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


def test_report_requires_auth_and_renders_analyst_text_literally(monkeypatch):
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    with TestClient(app) as client:
        assert client.get(f"/api/v1/vulnerabilities/{CVE}/research-report.md").status_code == 401
    text = research_export.literal('Line 1\n# heading ![image](https://example.invalid/file) <img>')
    assert "\n" not in text and "https://" not in text and "<img" not in text


def test_report_links_authoritative_bulletins_and_marks_corrections(db, monkeypatch):
    actor, task_id, old_id, new_id = (uuid4() for _ in range(4))
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, audit_events, research_tasks, research_results))
        conn.execute(users.insert().values(id=actor, login_key="fixture", password_hash="unused", role="analyst"))
        item = record(CVE, START, Claim(CVE, "title", "Synthetic report", "/title"),
                      Claim(CVE, "description", "Synthetic impact", "/description"),
                      Claim(CVE, "affected_range", {"ecosystem": "composer", "package": "test/application",
                                                    "raw_range": "<2"}, "/ranges/0"))
        ingest_batch(conn, "cve_program", SourceBatch((item,)))
        import_advisories(conn, [fixture_advisory(cve_id=CVE, disclosures=[{"kind": "poc", "status": "public"}])])
        conn.execute(research_tasks.insert().values(id=task_id, vulnerability_id=conn.scalar(select(vulnerabilities.c.id)),
            owner_id=actor, title="Check", objective="Inventory check"))
        fields = dict(research_task_id=task_id, recorded_by=actor, method_kind="inventory",
                      environment_summary="Fixture environment", observed_at=datetime.now(UTC))
        conn.execute(research_results.insert().values(**fields, id=old_id, outcome="inconclusive", evidence_summary="Earlier note"))
        conn.execute(research_results.insert().values(**fields, id=new_id, supersedes_id=old_id, outcome="confirmed",
                                                     evidence_summary="Current note"))
    monkeypatch.setattr(research_export, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    with TestClient(app) as client:
        response = client.get(f"/api/v1/vulnerabilities/{CVE.lower()}/research-report.md")
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith("text/markdown")
        assert response.headers["content-disposition"] == f'attachment; filename="{CVE}-research.md"'
        text = response.text
        assert "Synthetic impact" in text and "pkg:composer/test/application" in text
        assert "PoC：已公开" in text and "EXP：未知" in text
        assert "https://www.cnvd.org.cn/flaw/show/CNVD-2099-00001" in text
        assert "https://www.cve.org/CVERecord?id=" + CVE in text
        assert f"已被 `{new_id}` 更正" in text and f"更正原记录 `{old_id}`" in text
        assert "CycloneDX 规则修订 1" in text and "可供核查的版本范围 1 条" in text
        assert "Current note" in text and "Fixture environment" in text
        assert client.get("/api/v1/vulnerabilities/CVE-2099-99999/research-report.md").status_code == 404


def test_china_only_export_keeps_original_identity(db, monkeypatch):
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, audit_events))
        import_advisories(conn, [fixture_advisory(disclosures=[
            {"kind": "poc", "status": "public"}, {"kind": "exp", "status": "withdrawn"},
        ])])
    monkeypatch.setattr(research_export, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": uuid4(), "role": "analyst"}, "fixture"))
    with TestClient(app) as client:
        reply = client.get("/api/v1/china/advisories/CNVD-2099-00001/research-report.md")
        assert reply.status_code == 200, reply.text
        assert "CNVD-2099-00001 漏洞研究报告" in reply.text and "EXP：已撤回" in reply.text
        assert "公告明示的 CVE：未知" in reply.text and "PoC：已公开" in reply.text


def test_reports_require_current_public_poc_and_keep_sources(db, monkeypatch):
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, audit_events,
                                                research_tasks, research_results))
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Fixture", "/title")),)))
    for service in (research_export, china_api, intel_api):
        monkeypatch.setattr(service, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": uuid4(), "role": "analyst"}, "fixture"))
    paths = [f"/api/v1/vulnerabilities/{CVE}", "/api/v1/china/advisories/CNVD-2099-00001"]
    with TestClient(app) as client:
        for day, (disclosures, eligible) in enumerate((
            ([], False), ([{"kind": "poc", "status": "reported"}, {"kind": "exp", "status": "public"}], False),
            ([{"kind": "unknown", "status": "public"}], False), ([{"kind": "poc", "status": "public"}], True),
            ([{"kind": "poc", "status": "withdrawn"}], False),
        ), start=1):
            with db.begin() as conn:
                bulletin = fixture_advisory(cve_id=CVE, disclosures=disclosures,
                                           source_updated_at=f"2099-02-{day:02}T10:00:00Z")
                import_advisories(conn, [bulletin])
            for path in paths:
                detail = client.get(path).json()["data"]
                assert detail["research_report_available"] is eligible
                response = client.get(path + "/research-report.md")
                if eligible:
                    assert response.status_code == 200 and "PoC：已公开" in response.text
                else:
                    assert response.status_code == 404
                    assert response.json()["error"]["code"] == "research_report_unavailable"
                if path.startswith("/api/v1/china/"):
                    assert detail["canonical_url"] == bulletin.canonical_url
                    assert detail["history"][0]["snapshot_id"] == detail["snapshot_id"]


def test_independent_current_sources_govern_all_report_entries(db, monkeypatch):
    actor = uuid4()
    first = fixture_advisory(cve_id=CVE, disclosures=[{"kind": "poc", "status": "public"}])
    second = fixture_advisory(cve_id=CVE, source_key="cnnvd", native_id="CNNVD-209901-001",
                              canonical_url="https://www.cnnvd.org.cn/frontend/detail?id=fixture",
                              disclosures=[{"kind": "poc", "status": "public"}])
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, audit_events,
                                                research_tasks, research_results))
        conn.execute(users.insert().values(id=actor, login_key="fixture", password_hash="unused", role="analyst"))
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Fixture", "/title")),)))
        conn.execute(research_tasks.insert().values(id=uuid4(), vulnerability_id=conn.scalar(select(vulnerabilities.c.id)),
            owner_id=actor, title="Fixture", objective="Check"))
        import_advisories(conn, [first, second])
        snapshots = dict(conn.execute(select(source_records.c.external_key, source_records.c.current_snapshot_id)
                                     .where(source_records.c.external_key.in_([first.native_id, second.native_id]))).all())
        for snapshot in snapshots.values():
            conn.execute(china_observations.insert().values(id=uuid4(), recorded_by=actor, snapshot_id=snapshot,
                method_kind="inventory", outcome="inconclusive", environment_summary="Fixture", evidence_summary="Fixture",
                observed_at=START))
    for module in (intel_api, china_api, research_library, research_export):
        monkeypatch.setattr(module, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    paths = [f"vulnerabilities/{CVE}", *(f"china/advisories/{b.native_id}" for b in (first, second))]
    with TestClient(app, base_url="http://testserver/api/v1/") as client:
        for step, withdrawn in enumerate((None, first, second)):
            if withdrawn:
                revised = fixture_advisory(**{**withdrawn.model_dump(), "source_updated_at": "2099-01-30T10:00:00Z",
                                              "disclosures": [{"kind": "poc", "status": "withdrawn"}]})
                with db.begin() as conn:
                    import_advisories(conn, [revised])
            remaining = [b.native_id for b in (first, second)[step:]]
            eligible = bool(remaining)
            catalog = client.get("public-artifacts/catalog", params={"q": CVE}).json()["data"]
            assert {row["native_id"] for row in catalog} == set(remaining)
            for path in paths:
                detail = client.get(path).json()["data"]
                assert detail["research_report_available"] is eligible
                if "native_id" in detail:
                    evidence = detail["report_evidence"]
                    own, = detail["disclosure_evidence"]
                    assert own["snapshot_id"] == detail["snapshot_id"]
                    assert detail["report_check"]["total"] == 3
                else:
                    evidence = detail["disclosure_evidence"]
                assert {x["source_key"]: x["status"] for x in evidence} == {
                    b.source_key: "public" if b.native_id in remaining else "withdrawn" for b in (first, second)}
                response = client.get(path + "/research-report.md")
                if eligible:
                    assert response.is_success
                    assert all(b.canonical_url in response.text for b in (first, second))
                else:
                    assert response.status_code == 404 and response.json()["error"]["code"] == "research_report_unavailable"
            items = client.get("research-library").json()["data"]["items"]
            assert len(items) == 3 and all(i["research_report_available"] is eligible for i in items)
        for snapshot in snapshots.values():
            historical = client.get(f"source-snapshots/{snapshot}").json()["data"]
            assert historical["disclosure_review"]["observations"][0]["status"] == "public"


def test_shared_material_keeps_both_international_advisory_claims(db):
    from ciw.disclosure import disclosure_by_cve
    from ciw.public_poc import catalog_query

    def bulletin(when, status):
        claim = Claim(CVE, "public_disclosure", {"identity_key": "synthetic:shared", "kind": "poc",
                      "status": status}, "/references")
        return record(CVE, when, claim)

    with db.begin() as conn:
        china_advisory_snapshots.create(conn)
        for source in ("cve_program", "nvd"):
            ingest_batch(conn, source, SourceBatch((bulletin(START, "public"),)))
        assert {row.source_key for row in conn.execute(catalog_query(CVE))} == {"cve_program", "nvd"}
        ingest_batch(conn, "cve_program", SourceBatch((bulletin(START + timedelta(days=1), "withdrawn"),)))
        assert {x["source_key"]: x["status"] for x in disclosure_by_cve(conn, [CVE])[CVE]} == {
            "cve_program": "withdrawn", "nvd": "public"}
        assert [row.source_key for row in conn.execute(catalog_query(CVE))] == ["nvd"]


def test_verify_preview_checks_current_sources_review_eligibility_and_rendered_content(db, monkeypatch):
    from sqlalchemy import update

    actor = uuid4()
    other_id = "CNVD-2099-00002"
    def advisory(day, public, *, sibling=False):
        identifier = other_id if sibling else "CNVD-2099-00001"
        return fixture_advisory(cve_id=CVE, native_id=identifier, title=f"Fixture day {day}",
            canonical_url=f"https://www.cnvd.org.cn/flaw/show/{identifier}",
            disclosures=[] if sibling else [{"kind": "poc", "status": "public" if public else "withdrawn"}],
            source_updated_at=f"2099-02-{day:02}T11:00:00Z")

    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, audit_events,
                                                research_results, research_tasks))
        conn.execute(users.insert().values(id=actor, login_key="reader", password_hash="unused", role="analyst"))
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Fixture", "/title")),)))
        task = uuid4()
        conn.execute(research_tasks.insert().values(id=task, vulnerability_id=conn.scalar(select(vulnerabilities.c.id)),
            owner_id=actor, title="Original note", objective="Check"))
        import_advisories(conn, [advisory(1, True), advisory(1, False, sibling=True)])
    monkeypatch.setattr(research_export, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    paths = [f"/api/v1/vulnerabilities/{CVE}/research-report.md",
             "/api/v1/china/advisories/CNVD-2099-00001/research-report.md"]
    with TestClient(app) as client:
        def previews():
            replies = [client.get(path, params={"preview": True}) for path in paths]
            assert all(r.is_success and "no-store" in r.headers["cache-control"] for r in replies)
            return [r.json() for r in replies]

        def verify(versions, expected):
            for path, version in zip(paths, versions):
                response = client.get(path, params={"verify_basis": version["basis"]})
                assert response.status_code == expected, response.text
                if expected == 204:
                    assert response.content == b"" and "no-store" in response.headers["cache-control"]
                else:
                    assert response.json()["error"]["code"] == {404: "research_report_unavailable", 412: "research_report_changed"}[expected]

        first = previews()
        for doc, identifier in zip(first, (CVE, "CNVD-2099-00001")):
            assert doc["identifier"] == identifier and doc["filename"] == identifier + "-research.md"
            assert {s["external_key"] for s in doc["snapshots"]} == {CVE, "CNVD-2099-00001", other_id}
            assert doc["generated_at"] in doc["body"] and "Original note" in doc["body"]
        # Repeat after advancing only the export clock. The basis must not contain the generation time.
        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2100, 1, 1, tzinfo=tz)
        monkeypatch.setattr(research_export, "datetime", Later)
        second = previews()
        assert [s["basis"] for s in first] == [s["basis"] for s in second]
        assert first[0]["generated_at"] != second[0]["generated_at"]
        verify(first, 204)
        # An explicitly mapped sibling changes while the report-qualifying source stays public.
        with db.begin() as conn:
            import_advisories(conn, [advisory(2, False, sibling=True)])
        verify(first, 412)
        revised = previews()
        verify(revised, 204)
        with db.begin() as conn:
            conn.execute(update(research_tasks).where(research_tasks.c.id == task).values(title="Corrected note"))
        verify(revised, 412)
        corrected = previews()
        assert all("Corrected note" in doc["body"] for doc in corrected)
        with db.begin() as conn:
            import_advisories(conn, [advisory(3, False)])
        verify(corrected, 404)
        for path in paths:
            assert client.get(path, params={"preview": True}).status_code == 404
