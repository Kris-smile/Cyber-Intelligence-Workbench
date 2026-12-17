"""Signed notification gates, transactional retry generations and uncertain outcomes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import json
import time
from types import SimpleNamespace
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import func, select, update

from ciw import auth, notification_api, notification_config, notification_jobs
from ciw.ai_schema import model_profiles, ai_runs
from ciw.notification_config import NotificationSettings, sign
from ciw.notification_jobs import enqueue_publication
from ciw.notification_schema import notification_deliveries as deliveries, notification_dispatches as dispatches
from ciw.report_schema import reports, report_revisions
from ciw.schema import audit_events, jobs, metadata, users
from test_intel_store import db

CALLBACK_KEY = b"synthetic-fixture-incoming-key-00000000"
EVENT_KEY = b"synthetic-fixture-outgoing-key-00000000"
CALLBACK = "/api/v1/integrations/n8n/delivery-status"


def fixture_config():
    return NotificationSettings(n8n_callback_secret=SecretStr(CALLBACK_KEY.decode()),
                                n8n_outbound_secret=SecretStr(EVENT_KEY.decode()),
                                n8n_webhook_url="http://n8n:5678/webhook/ciw-report")


def signed(client, event, *, key=CALLBACK_KEY, stamp=None):
    raw = json.dumps(event, ensure_ascii=False).encode()
    stamp = str(stamp if stamp is not None else int(time.time()))
    return client.post(CALLBACK, content=raw, headers={
        "Content-Type": "application/json", "X-CIW-Timestamp": stamp, "X-CIW-Signature": sign(key, stamp, raw),
    })


@pytest.fixture
def notification_db(db, monkeypatch):
    with db.begin() as conn:
        metadata.create_all(conn, tables=[jobs, audit_events, model_profiles, ai_runs, reports, report_revisions,
                                           deliveries, dispatches])
        actor, report, revision = uuid4(), uuid4(), uuid4()
        now = datetime.now(UTC)
        conn.execute(users.insert().values(id=actor, login_key="fixture", role="admin", password_hash="unused"))
        conn.execute(reports.insert().values(id=report, report_date=now.date(), timezone="UTC",
                                            window_start=now, window_end=now + timedelta(days=1)))
        conn.execute(report_revisions.insert().values(id=revision, report_id=report, revision_no=1,
                                                     body_markdown="Synthetic", input_manifest={}))
        job = enqueue_publication(conn, report, revision, now.date(), actor)
        assert not enqueue_publication(conn, report, revision, now.date(), actor)
        delivery = conn.execute(select(deliveries)).mappings().one()
        assert conn.scalar(select(func.count()).select_from(dispatches)) == 1
    monkeypatch.setattr(notification_api, "engine", lambda: db)
    monkeypatch.setattr(notification_jobs, "engine", lambda: db)
    monkeypatch.setattr(notification_api, "configuration", fixture_config)
    monkeypatch.setattr(auth, "limit", lambda *args: None)
    app = FastAPI()
    app.include_router(notification_api.router)
    @app.middleware("http")
    async def request_id(request, next_handler):
        request.state.request_id = uuid4().hex
        return await next_handler(request)

    user = {"id": actor, "role": "admin"}
    app.dependency_overrides[auth.session] = lambda: (user, "csrf")
    with TestClient(app) as client:
        yield client, delivery, user, job


def test_one_send_claim_and_manual_retry(notification_db, db):
    client, item, user, _ = notification_db
    body = {"event_key": item["event_key"], "generation": 1, "status": "accepted"}
    assert signed(client, body, key=EVENT_KEY).status_code == 401
    assert signed(client, body, stamp=int(time.time()) - 310).status_code == 401
    with ThreadPoolExecutor(2) as pool:
        allowed = list(pool.map(lambda _: signed(client, body).json()["data"]["send_allowed"], range(2)))
    assert sorted(allowed) == [False, True]
    retry = f"/api/v1/notifications/{item['id']}/retry"
    retry_request = {"generation": 1, "unsent_evidence": "Synthetic check of receiver records"}
    headers = {"Idempotency-Key": "retry-first"}
    assert client.post(retry, json=retry_request, headers=headers).status_code == 409
    with db.begin() as conn:
        conn.execute(update(deliveries).values(confirmation_due_at=datetime.now(UTC) - timedelta(minutes=1)))
    notification_jobs.expire_deliveries()
    assert client.get("/api/v1/notifications").json()["data"][0]["state"] == "unknown"
    user["role"] = "analyst"
    assert client.post(retry, json=retry_request, headers=headers).status_code == 403
    user["role"] = "admin"
    res = client.post(retry, json=retry_request, headers=headers)
    assert res.status_code == 202, res.text
    assert client.post(retry, json=retry_request, headers=headers).json() == res.json()
    # Stale confirmation cannot claim or complete the new generation.
    confirmed = {**body, "status":"confirmed", "provider_ref":"101"}
    assert signed(client, confirmed).json()["data"]["state"] == "pending"
    assert signed(client, {**body, "generation":2}).json()["data"]["send_allowed"]
    assert signed(client, {**confirmed, "generation":2}).json()["data"]["state"] == "confirmed"
    assert signed(client, {**body, "generation":2, "status":"failed"}).json()["data"]["state"] == "confirmed"


def test_worker_disabled_and_minimal_signed_event(notification_db, db, monkeypatch):
    _, _, _, job_id = notification_db
    now = datetime.now(UTC)
    with db.begin() as conn:
        job = conn.execute(update(jobs).where(jobs.c.id == job_id).values(
            state="running", attempt_count=1, lease_token=uuid4(), lease_until=now + timedelta(minutes=1),
        ).returning(jobs)).mappings().one()
    calls = []
    monkeypatch.setattr(notification_jobs, "outbound_configured", lambda: False)
    notification_jobs.execute_delivery(job, lambda job, error=None, **kw: calls.append(error))
    assert calls == ["notification_not_configured"]
    with db.connect() as conn:
        assert conn.scalar(select(deliveries.c.state)) == "failed"
    captured = []
    monkeypatch.setattr(notification_jobs, "configuration", fixture_config)
    class Receipt:
        status = 202
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return None
    def post(req, timeout):
        captured.append(json.loads(req.data))
        return Receipt()
    monkeypatch.setattr(notification_jobs, "build_opener", lambda *args: SimpleNamespace(open=post))
    with db.connect() as conn:
        row = conn.execute(notification_jobs.delivery_query()).mappings().one()
    notification_jobs.post_webhook(row)
    envelope, = captured
    assert sign(EVENT_KEY, envelope["timestamp"], envelope["event"].encode()) == envelope["signature"]
    payload = json.loads(envelope["event"])
    assert set(payload) == {"title", "url", "generation", "report_revision_id", "event_key"}
    assert payload["url"] is None and payload["event_key"] == row["event_key"]
    # Exhausted worker leases before transport initialization cannot strand a pending delivery.
    with db.begin() as conn:
        conn.execute(update(jobs).where(jobs.c.id == job_id).values(state="failed"))
        conn.execute(update(deliveries).values(state="pending", confirmation_due_at=None))
    notification_jobs.expire_deliveries()
    with db.connect() as conn:
        assert conn.scalar(select(deliveries.c.state)) == "unknown"


def test_callback_signature_bounds_without_db(monkeypatch):
    app = FastAPI()
    app.include_router(notification_api.router)
    monkeypatch.setattr(auth, "limit", lambda *args: None)
    monkeypatch.setattr(notification_api, "configuration", fixture_config)
    with TestClient(app) as client:
        assert client.post(CALLBACK, content=b"X"*2049).status_code == 413
        assert client.post(CALLBACK, json={}).status_code == 401
        assert signed(client, {"status":"confirmed"}).status_code == 422
    assert notification_config.valid_url("http://n8n:5678/webhook/ciw-report", internal=True)
    assert not notification_config.valid_url("http://www.example.invalid/webhook/test", internal=True)
    assert not notification_config.valid_url("https://user@example.invalid/webhook")
