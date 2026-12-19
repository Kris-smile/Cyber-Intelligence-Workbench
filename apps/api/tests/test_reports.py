"""Calendar boundaries, immutable inputs, optimistic editing and publishing."""
from datetime import UTC, date, datetime, time, timedelta
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select, update

from ciw import auth, report_api, report_jobs
from ciw.china_import import ChinaAdvisory, import_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.notification_schema import notification_deliveries, notification_dispatches
from ciw.report_schema import TABLES, report_revisions, workspace_settings
from ciw.research_schema import research_tasks, research_results
from ciw.schema import audit_events, jobs, job_attempts, metadata, users
from ciw.ai_schema import TABLES as AI_TABLES
from ciw.tasks import finish_attempt
from test_intel_store import CVE, db, record


def test_schedule_chooses_first_valid_minute_and_earlier_fold():
    ny = ZoneInfo("America/New_York")
    assert report_jobs.scheduled_time(date(2025, 3, 9), time(2, 30), ny) == datetime(2025, 3, 9, 7, tzinfo=UTC)
    assert report_jobs.scheduled_time(date(2025, 11, 2), time(1, 30), ny) == datetime(2025, 11, 2, 5, 30, tzinfo=UTC)
    assert report_jobs.next_due(datetime(2025, 11, 2, 6, tzinfo=UTC), time(1, 30), ny).day == 3


@pytest.fixture
def workspace(db, monkeypatch):
    actor = uuid4()
    with db.begin() as conn:
        metadata.create_all(conn, tables=(jobs, job_attempts, audit_events, china_advisory_snapshots, *AI_TABLES,
                                          *TABLES, research_tasks, research_results, notification_deliveries, notification_dispatches))
        conn.execute(users.insert().values(id=actor, login_key="fixture", role="admin", active=True, password_hash="unused"))
        conn.execute(workspace_settings.insert().values(singleton=True))
    monkeypatch.setattr(report_api, "engine", lambda: db)
    monkeypatch.setattr(report_jobs, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *args: None)
    monkeypatch.setattr(report_api, "delivery_configured", lambda: False)
    app = FastAPI()
    @app.middleware("http")
    async def set_request_id(request, call_next):
        request.state.request_id = uuid4().hex
        return await call_next(request)
    app.include_router(report_api.router)
    app.dependency_overrides[auth.session] = lambda: ({"role": "admin", "id": actor}, "")
    with TestClient(app) as client:
        yield client, db, actor


def run_job(db, job_id):
    identity = UUID(str(job_id))
    with db.begin() as conn:
        row = conn.execute(update(jobs).where(jobs.c.id == identity, jobs.c.state == "queued").values(
            lease_until=datetime.now(UTC) + timedelta(minutes=2), lease_token=uuid4(), state="running", attempt_count=1,
        ).returning(jobs)).mappings().one()
    report_jobs.generate_report(row, finish_attempt)
    with db.connect() as conn:
        return conn.execute(select(jobs).where(jobs.c.id == identity)).mappings().one()


def test_reports_keep_both_editions_and_published_version(workspace, monkeypatch):
    client, db, _ = workspace
    now = datetime.now(UTC)
    today = now.date()
    start = datetime.combine(today, time.min, UTC)
    with db.begin() as conn:
        for when, title in ((start, "Synthetic title in window"), (start + timedelta(days=1), "Synthetic future title")):
            record_ = record(CVE, when, Claim(CVE, "title", title, "/title"))
            ingest_batch(conn, "cve_program", SourceBatch((record_,)), now=when)
        import_advisories(conn, [ChinaAdvisory(source_key="cnvd", native_id="CNVD-2099-00001",
            title="合成日报夹具", canonical_url="https://www.cnvd.org.cn/flaw/show/CNVD-2099-00001")])
    path = "/api/v1/reports"
    key = {"Idempotency-Key": "generate"}
    body = {"report_date": today.isoformat(), "timezone": "UTC"}
    submitted = client.post(path + "/generate", json=body, headers=key)
    assert submitted.status_code == 202, submitted.text
    assert client.post(path + "/generate", json=body, headers=key).json() == submitted.json()
    assert client.post(path + "/generate", json={**body, "timezone": "Asia/Shanghai"}, headers=key).status_code == 409
    completed = run_job(db, submitted.json()["data"]["job_id"])
    assert completed["state"] == "succeeded", completed
    report_id = completed["result_ref"]["report_id"]
    url = f"{path}/{report_id}"
    result = client.get(url)
    data = result.json()["data"]
    draft = data["current_draft"]
    assert {k: draft["input_manifest"][k] for k in ("international_count", "china_count")} == {
        "international_count": 1, "china_count": 1}
    assert len(draft["items"]) == 2
    assert draft["input_manifest"]["template_version"] == "zh-local-3"
    assert "CNVD · 手动导入 · 最近导入" in draft["body_markdown"]
    assert CVE in draft["body_markdown"] and "CNVD-2099-00001" in draft["body_markdown"]
    assert "future title" not in draft["body_markdown"]
    published = {"revision_id": draft["id"]}
    assert client.post(url + "/publish", json=published, headers=key).status_code == 428
    headers = {"Idempotency-Key": "publish", "If-Match": result.headers["ETag"]}
    assert client.post(url + "/publish", json=published, headers=headers).status_code == 200
    assert client.post(url + "/publish", json=published, headers=headers).status_code == 200
    text = {"body_markdown": "人工补充的已核实资料"}
    assert client.post(url + "/revisions", json=text, headers=headers).status_code == 412
    edit_headers = {"Idempotency-Key": "edit", "If-Match": client.get(url).headers["ETag"]}
    changed = client.post(url + "/revisions", json=text, headers=edit_headers)
    assert changed.status_code == 201
    assert client.post(url + "/revisions", json=text, headers=edit_headers).json() == changed.json()
    after = client.get(url).json()["data"]
    assert after["current_draft"]["body_markdown"] == text["body_markdown"]
    assert after["published_revision"] == draft
    snapshot = client.get(url, params={"revision_id": draft["id"]}).json()["data"]["selected_revision"]
    assert snapshot == draft
    assert client.get(url, params={"revision_id": str(uuid4())}).status_code == 404
    assert len(client.get(url + "/revisions").json()["data"]) == 2
    with db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(notification_deliveries)) == 0
    monkeypatch.setattr(report_api, "delivery_configured", lambda: True)
    cfg = client.get("/api/v1/settings")
    assert client.patch("/api/v1/settings", json={"notifications_enabled": True},
                        headers={"If-Match": cfg.headers["ETag"]}).status_code == 200
    second_publication = {"revision_id": after["current_draft_id"]}
    send_headers = {"Idempotency-Key": "send-new", "If-Match": client.get(url).headers["ETag"]}
    for _ in range(2):
        assert client.post(url + "/publish", json=second_publication, headers=send_headers).status_code == 200
    with db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(notification_deliveries)) == 1
        assert conn.scalar(select(func.count()).select_from(notification_dispatches)) == 1
    another = client.post(path + "/generate", json={**body, "timezone": "Asia/Shanghai"},
                          headers={"Idempotency-Key": "other-zone"})
    assert run_job(db, another.json()["data"]["job_id"])["last_error_code"] == "report_timezone_conflict"


def test_scheduler_and_empty_report(workspace):
    client, db, _ = workspace
    cfg = client.get("/api/v1/settings")
    assert not cfg.json()["data"]["schedule_enabled"]
    assert not cfg.json()["data"]["notifications_enabled"]
    assert client.patch("/api/v1/settings", json={"notifications_enabled": True},
                        headers={"If-Match": cfg.headers["ETag"]}).status_code == 409
    changed = client.patch("/api/v1/settings", json={"schedule_enabled": True, "timezone": "Asia/Shanghai",
                          "daily_time": "08:00"}, headers={"If-Match": cfg.headers["ETag"]})
    assert changed.status_code == 200, changed.text
    with db.begin() as conn:
        conn.execute(update(workspace_settings).values(next_daily_due_at=datetime(2032, 1, 1, tzinfo=UTC)))
    now = datetime(2032, 1, 4, 6, tzinfo=UTC)
    report_jobs.queue_due_report(now)
    report_jobs.queue_due_report(now)
    with db.connect() as conn:
        job = conn.execute(select(jobs)).mappings().one()
        assert job["payload"] == {"report_date": "2032-01-03", "timezone": "Asia/Shanghai"}
        assert conn.scalar(select(workspace_settings.c.next_daily_due_at)) > now
    assert run_job(db, job["id"])["state"] == "succeeded"
    with db.connect() as conn:
        revision = conn.execute(select(report_revisions)).mappings().one()
        assert "暂无本地观察记录" in revision["body_markdown"]
        assert revision["input_manifest"]["international_count"] == revision["input_manifest"]["china_count"] == 0


def test_report_manifest_tracks_verification_corrections(workspace):
    from ciw.intel_schema import vulnerabilities

    _, db, actor = workspace
    start = datetime.now(UTC) - timedelta(minutes=10)
    with db.begin() as conn:
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, start, Claim(CVE, "title", "Fixture", "/title")),)))
        task_id, initial, correction = uuid4(), uuid4(), uuid4()
        conn.execute(research_tasks.insert().values(id=task_id, owner_id=actor, title="Fixture", objective="Audit",
            vulnerability_id=conn.scalar(select(vulnerabilities.c.id))))
        fields = dict(research_task_id=task_id, recorded_by=actor, method_kind="inventory", environment_summary="fixture",
                      observed_at=start, evidence_summary="private fixture note")
        conn.execute(research_results.insert().values(**fields, id=initial, outcome="inconclusive"))
        conn.execute(research_results.insert().values(**fields, id=correction, outcome="confirmed", supersedes_id=initial))
        body, manifest, _ = report_jobs.compose(conn, start.date(), "UTC", start, start + timedelta(days=1))
        assert manifest["verification_count"] == 1
        assert manifest["verifications"][0]["result_id"] == str(correction)
        assert "资产清单核查，已确认" in body
        assert "private fixture note" not in body
