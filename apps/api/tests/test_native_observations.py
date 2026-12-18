"""Native observations retain the viewed source snapshot across upstream revisions."""
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from ciw import auth, research_api, research_export
from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.main import app
from ciw.schema import audit_events, users
from test_china_advisories import fixture_advisory
from test_intel_store import db


def test_native_observations_are_fenced_idempotent_and_retained(db, monkeypatch):
    actor = uuid4()
    note_url = "/api/v1/china/advisories/CNVD-2099-00001/observations"
    with db.begin() as conn:
        users.metadata.create_all(conn, tables=(china_advisory_snapshots, china_observations, audit_events))
        conn.execute(users.insert().values(id=actor, login_key="fixture", password_hash="unused", role="analyst"))
        import_advisories(conn, [fixture_advisory(source_updated_at="2099-01-01T00:00:00Z")])
        first = str(conn.scalar(select(china_advisory_snapshots.c.snapshot_id)))
    monkeypatch.setattr(research_api, "engine", lambda: db)
    monkeypatch.setattr(research_export, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": actor, "role": "analyst"}, "fixture"))
    body = {"snapshot_id": first, "method_kind": "inventory", "outcome": "inconclusive",
            "environment_summary": "Local fixture", "evidence_summary": "Native evidence without CVE",
            "observed_at": "2099-01-01T13:00:00Z"}
    with TestClient(app) as client:
        assert client.get(note_url).json() == {"data": [], "total": 0}
        original = client.post(note_url, json=body, headers={"Idempotency-Key": "save"})
        assert original.status_code == 201, original.text
        assert original.json()["data"]["snapshot_id"] == first
        assert client.post(note_url, json={**body, "outcome": "confirmed"},
                           headers={"Idempotency-Key": "save"}).status_code == 409
        with db.begin() as conn:
            import_advisories(conn, [fixture_advisory(source_updated_at="2099-01-02T00:00:00Z", title="New bulletin",
                                                      disclosures=[{"kind": "poc", "status": "public"}])])
            second = str(conn.scalar(select(china_advisory_snapshots.c.snapshot_id)
                                     .where(china_advisory_snapshots.c.title == "New bulletin")))
        assert client.post(note_url, json=body, headers={"Idempotency-Key": "save"}).json() == original.json()
        stale = client.post(note_url, json=body, headers={"Idempotency-Key": "new"})
        assert stale.status_code == 409 and stale.json()["error"]["code"] == "advisory_snapshot_changed"
        assert client.post(note_url, json={**body, "snapshot_id": second}, headers={"Idempotency-Key": "new"}).status_code == 201
        listed = client.get(note_url).json()
        assert listed["total"] == 2 and [x["snapshot_id"] for x in listed["data"]] == [second, first]
        md = client.get(note_url.replace("observations", "research-report.md"))
        assert md.status_code == 200 and "Native evidence without CVE" in md.text and first in md.text
        assert client.post(note_url, json={**body, "evidence_summary": "unsafe\x00text"},
                           headers={"Idempotency-Key": "invalid"}).status_code == 422
