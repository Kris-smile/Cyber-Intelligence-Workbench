"""Overview semantics across discovery, repeated disclosures, scoring and human task state."""

from datetime import timedelta
from uuid import uuid4
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from ciw import auth, overview
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.intel_schema import component_watches, components, source_snapshots, vulnerabilities
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.main import app
from ciw.report_schema import reports, report_revisions, workspace_settings
from ciw.research_schema import research_tasks
from ciw.schema import audit_events, users
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


@pytest.fixture
def workspace(db, monkeypatch):
    actor = uuid4()
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=[workspace_settings, reports, report_revisions, research_tasks, audit_events,
                                                china_advisory_snapshots])
        conn.execute(users.insert().values(id=actor, login_key="reader", role="analyst", active=True,
                                           password_hash="unused"))
    monkeypatch.setattr(overview, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    with TestClient(app) as client:
        def load(day):
            response = client.get("/api/v1/dashboard", params={"date": day, "timezone": "Asia/Shanghai"})
            assert response.status_code == 200, response.text
            return response.json()["data"]
        yield actor, load


def test_dashboard_distinguishes_initial_and_observed_empty_catalogs(db, workspace):
    _, load = workspace
    initial = load("2099-01-01")
    assert initial["metrics"] == {"new_cves": None, "high_risk_cves": None,
                                 "new_poc_disclosures": None, "open_research_tasks": 0}
    assert initial["remediation_queue"] == initial["new_poc_evidence"] == []
    with db.begin() as conn:
        ingest_batch(conn, "epss", SourceBatch((), complete=True), now=START)
    assert load("2099-01-01")["metrics"]["new_poc_disclosures"] is None
    with db.begin() as conn:
        ingest_batch(conn, "github_advisory", SourceBatch((), complete=True), now=START)
    synced = load("2099-01-01")["metrics"]
    assert synced["new_cves"] == synced["high_risk_cves"] == 0
    assert synced["new_poc_disclosures"] == 0
    with db.begin() as conn:
        import_advisories(conn, [fixture_advisory(disclosures=[{"kind": "poc", "status": "public"}])])
        import_advisories(conn, [fixture_advisory(source_updated_at="2099-02-01T10:00:00Z", title="Correction",
                                                  disclosures=[{"kind": "poc", "status": "public"}])])
        snapshot, fetched = conn.execute(select(source_snapshots.c.id, source_snapshots.c.fetched_at)
                                         .order_by(source_snapshots.c.fetched_at, source_snapshots.c.id).limit(1)).one()
    report_day = load(fetched.astimezone(ZoneInfo("Asia/Shanghai")).date().isoformat())
    assert report_day["metrics"]["new_poc_disclosures"] == 1
    assert report_day["new_poc_evidence"] == [
        {"source_key": "cnvd", "external_key": "CNVD-2099-00001", "snapshot_id": str(snapshot)},
    ]


def test_dashboard_uses_current_remediation_signals_and_local_first_observations(db, workspace):
    actor, load = workspace
    second = "CVE-2099-10002"
    observed = START + timedelta(hours=16)  # Midnight at the start of Jan 2 in Shanghai.
    base_claims = (
        Claim(CVE, "affected_range", {"ecosystem": "maven", "package": "example:lib", "raw_range": "[1,2)"}, "/range"),
        Claim(CVE, "cvss", {"version": "3.1", "score": 9.1}, "/cvss"),
    )
    disclosure = {"kind": "poc", "status": "reported", "identity_key": "fixture:one"}
    with db.begin() as conn:
        known = record(CVE, observed, *base_claims, Claim(CVE, "public_disclosure", disclosure, "/status"))
        revised = record(CVE, observed + timedelta(days=1), *base_claims,
                         Claim(CVE, "public_disclosure", {**disclosure, "status": "public"}, "/status"))
        generic = record(second, observed, Claim(second, "public_disclosure", {
            "kind": "unknown", "status": "reported", "identity_key": "fixture:two",
        }, "/status"))
        ingest_batch(conn, "cve_program", SourceBatch((known, generic)), now=observed)
        ingest_batch(conn, "cve_program", SourceBatch((revised,)), now=observed + timedelta(days=1))
        component = conn.scalar(select(components.c.id))
        conn.execute(component_watches.insert().values(id=uuid4(), component_id=component, enabled=True,
                                                        changed_by=actor))
        task = uuid4()
        vuln = conn.scalar(select(vulnerabilities.c.id).where(vulnerabilities.c.cve_id == CVE))
        for status in ("in_review", "closed"):
            conn.execute(research_tasks.insert().values(
                id=task if status == "in_review" else uuid4(), owner_id=actor, vulnerability_id=vuln,
                status=status, title="Review patch", objective="Review installed package version",
            ))
        catalog = record("__catalog__", observed)
        kev = record(second, observed, Claim(second, "kev_status", "listed", "/kev"))
        ingest_batch(conn, "cisa_kev", SourceBatch((catalog, kev), complete=True), now=observed)
    current = load("2099-01-02")
    assert current["metrics"] == {"new_cves": 2, "high_risk_cves": 1, "new_poc_disclosures": 1, "open_research_tasks": 1}
    observation, = current["new_poc_evidence"]
    assert (observation["source_key"], observation["external_key"]) == ("cve_program", CVE)
    first, listed = current["remediation_queue"]
    assert (first["cve_id"], first["priority"], first["watched_match"], first["open_task_id"]) == (CVE, "P1", True, str(task))
    assert not first["score_conflicted"] and float(first["cvss_score"]) == 9.1
    assert (listed["cve_id"], listed["priority"], listed["kev_status"], listed["open_task_id"]) == (second, "P2", "listed", None)
    assert load("2099-01-03")["metrics"]["new_poc_disclosures"] == 0

    with db.begin() as conn:
        conflict = record("GHSA-fixture", observed, Claim(CVE, "cvss", {"version": "3.1", "score": 6.0}, "/cvss"))
        ingest_batch(conn, "github_advisory", SourceBatch((conflict,)), now=observed)
    conflicted = load("2099-01-02")
    assert conflicted["metrics"]["high_risk_cves"] is None
    assert [item["cve_id"] for item in conflicted["remediation_queue"]] == [second]
