"""A research library entry counts final observations across all tasks for one CVE."""
from datetime import timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from ciw import auth, research_library
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.intel_schema import source_records, vulnerabilities
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app
from ciw.research_schema import research_results, research_tasks
from ciw.schema import audit_events, users
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


def test_library_groups_by_cve_and_excludes_superseded_rows(db, monkeypatch):
    actor, earlier, later, old_result = (uuid4() for _ in range(4))
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(research_tasks, research_results, china_advisory_snapshots, china_observations, audit_events))
        conn.execute(users.insert().values(id=actor, login_key="fixture", password_hash="unused", role="analyst"))
        for identifier in (CVE, "CVE-2099-99999"):
            item = record(identifier, START, Claim(identifier, "title", "Research fixture", "/title"))
            ingest_batch(conn, "cve_program", SourceBatch((item,)))
        target = conn.scalar(select(vulnerabilities.c.id).where(vulnerabilities.c.cve_id == CVE))
        fields = {"vulnerability_id": target, "owner_id": actor, "objective": "Check"}
        conn.execute(research_tasks.insert().values(id=earlier, title="Check 100%", updated_at=START, **fields))
        conn.execute(research_tasks.insert().values(id=later, title="Second task", updated_at=START+timedelta(days=1), **fields))
        fields = {"research_task_id": earlier, "recorded_by": actor, "method_kind": "inventory", "observed_at": START,
                  "environment_summary": "Fixture", "evidence_summary": "Fixture"}
        conn.execute(research_results.insert().values(id=old_result, outcome="failed", **fields))
        conn.execute(research_results.insert().values(id=uuid4(), supersedes_id=old_result, outcome="confirmed", **fields))
    monkeypatch.setattr(research_library, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    with TestClient(app) as client:
        response = client.get("/api/v1/research-library", params={"q": "100%", "page": 9})
        assert response.status_code == 200, response.text
        data = response.json()["data"]
        assert (data["total"], data["page"], data["total_pages"], data["page_size"]) == (1, 1, 1, 25)
        item, = data["items"]
        assert item["research_report_available"] is False
        assert item["task_count"] == 2 and item["result_count"] == 1 and item["cve_id"] == CVE
        assert item["latest_result"]["task_id"] == str(earlier) and item["latest_result"]["outcome"] == "confirmed"
        assert item["latest_task_id"] == str(later)
        assert client.get("/api/v1/research-library", params={"q": "CVE-2099-99999"}).json()["data"]["total"] == 0

def test_native_and_cve_knowledge_entries_paginate_together(db, monkeypatch):
    actor = uuid4()
    native_id = "CNVD-2099-00001"
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(research_tasks, research_results, china_advisory_snapshots,
                                                china_observations, audit_events))
        conn.execute(users.insert().values(id=actor, login_key="reader", password_hash="unused", role="analyst"))
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, Claim(CVE, "title", "Fixture", "/title")),)))
        conn.execute(research_tasks.insert().values(id=uuid4(), owner_id=actor, objective="Fixture", title="Inventory",
            vulnerability_id=conn.scalar(select(vulnerabilities.c.id)), updated_at=START))
        import_advisories(conn, [fixture_advisory(cve_id=CVE)])
        snapshot = conn.scalar(select(source_records.c.current_snapshot_id).where(source_records.c.external_key == native_id))
        for hours in (1, 2):
            at = START + timedelta(hours=hours)
            conn.execute(china_observations.insert().values(id=uuid4(), recorded_by=actor, snapshot_id=snapshot,
                method_kind="inventory", outcome="confirmed", observed_at=at, created_at=at,
                environment_summary="Fixture", evidence_summary="Fixture"))
        import_advisories(conn, [fixture_advisory(cve_id=CVE, title="Revised bulletin",
            disclosures=[{"kind": "poc", "status": "public"}], source_updated_at="2099-03-03T10:00:00Z")])
    monkeypatch.setattr(research_library, "engine", lambda:db)
    monkeypatch.setattr(research_library, "PAGE_SIZE", 1)
    first = research_library.research_library(CVE, 1)["data"]
    assert (first["total"], first["total_pages"]) == (2, 2)
    native, = first["items"]
    assert (native["identifier"], native["cve_id"], native["kind"], native["task_count"], native["result_count"]
            ) == (native_id, CVE, "china", 0, 2)
    assert native["latest_task_id"] is None and native["latest_result"]["task_id"] is None
    assert native["title"] == "Revised bulletin" and native["latest_result"]["observed_at"] == START+timedelta(hours=2)
    second, = research_library.research_library(CVE, 2)["data"]["items"]
    assert native["research_report_available"] and second["research_report_available"]
    assert second["kind"] == "cve" and second["identifier"] == second["cve_id"] == CVE
    assert research_library.research_library(native_id, 1)["data"]["total"] == 1
    with db.begin() as conn:
        conn.execute(source_records.update().where(source_records.c.external_key == native_id).values(active=False))
    assert research_library.research_library(native_id, 1)["data"]["total"] == 0
    assert research_library.research_library(CVE, 1)["data"]["items"][0]["research_report_available"] is False
