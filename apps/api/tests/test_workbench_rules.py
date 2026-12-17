"""Integration checks for workspace automation and component rankings."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import func, select

from ciw import ai_jobs, ai_model, intel_jobs, research_api, triage_schedule
from ciw.ai_schema import ai_runs
from ciw.intel_schema import component_watches, components
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.report_schema import workspace_settings
from ciw.schema import audit_events, users
from test_intel_store import CVE, db, record


def test_hotspots_and_scheduled_review_share_current_component_evidence(db, monkeypatch):
    actor = uuid4()
    now = datetime.now(UTC) - timedelta(minutes=1)
    profile = ai_model.Profile("http://127.0.0.1/chat/completions", "fixture")
    for module in (research_api, triage_schedule, ai_jobs):
        monkeypatch.setattr(module, "engine", lambda: db)
    for module in (triage_schedule, ai_model):
        monkeypatch.setattr(module, "current_profile", lambda: profile)
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=[workspace_settings, audit_events])
        conn.execute(users.insert().values(id=actor, login_key="operator", password_hash="unused", role="admin", active=True))
        conn.execute(workspace_settings.insert().values(singleton=True, intel_auto_sync=False))
        assert not intel_jobs.collection_enabled(conn)
        for cve, when in [(CVE, now), ("CVE-2099-77777", now-timedelta(days=9))]:
            claims = [Claim(cve, "cvss", {"version":"3.1","score":9.1,"vector":"CVSS:3.1/AV:N"}, "/cvss")]
            for interval in ["< 1.0", ">= 3.2"]:
                claims.append(Claim(cve, "affected_range", {"ecosystem":"maven", "package":"test:widget",
                    "raw_range": interval}, "/ranges"))
            ingest_batch(conn, "cve_program", SourceBatch((record(cve, when, *claims),)), now=when)
        component_id = conn.scalar(select(components.c.id))
        conn.execute(component_watches.insert().values(id=uuid4(), component_id=component_id, enabled=True, changed_by=actor))
    assert research_api.component_hotspots("7")["data"]["items"][0]["cve_count"] == 1
    item = research_api.component_hotspots("30")["data"]["items"][0]
    assert (item["cve_count"], item["high_count"], item["watched"]) == (2, 2, True)
    triage_schedule.queue_due_triage()
    with db.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(ai_runs)) == 0
        conn.execute(workspace_settings.update().values(auto_triage_owner_id=actor))
    for _ in range(2):
        triage_schedule.queue_due_triage()
    with db.connect() as conn:
        run = conn.execute(select(ai_runs)).mappings().one()
        assert run["requested_by"] == actor and run["agent_key"] == "vulnerability_triage"
        event = conn.execute(select(audit_events).where(audit_events.c.action == "ai.submit")).mappings().one()
        assert event["safe_details"]["scheduled"]
