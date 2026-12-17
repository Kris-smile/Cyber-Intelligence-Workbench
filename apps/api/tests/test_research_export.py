"""Exports keep claimed impact, disclosure attribution and local outcomes distinct."""
from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from ciw import auth, research_export
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.intel_schema import vulnerabilities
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
        import_advisories(conn, [fixture_advisory(disclosures=[{"kind": "exp", "status": "withdrawn"}])])
    monkeypatch.setattr(research_export, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": uuid4(), "role": "analyst"}, "fixture"))
    with TestClient(app) as client:
        reply = client.get("/api/v1/china/advisories/CNVD-2099-00001/research-report.md")
        assert reply.status_code == 200, reply.text
        assert "CNVD-2099-00001 漏洞研究报告" in reply.text and "EXP：已撤回" in reply.text
        assert "公告明示的 CVE：未知" in reply.text and "PoC：未知" in reply.text
