"""Phase 2 regression across the HTTP, job, adapter and database boundaries."""

from datetime import UTC, datetime, timedelta
import os
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import update

from ciw import auth, intel_sources
from ciw.config import engine
from ciw.intel_sources import GHSA_URL, SourceResponse
from ciw.main import app
from ciw.schema import jobs, users
from ciw.tasks import run_job


@pytest.mark.skipif(not os.getenv("CIW_TEST_INTEL_API"), reason="requires an empty migrated test database")
def test_sync_reuses_job_and_preserves_provenance(monkeypatch):
    synthetic_cve = "CVE-2099-44001"
    updated_at = datetime.now(UTC) - timedelta(minutes=1)
    advisory = {
        "ghsa_id": "GHSA-cfgh-jmpq-rvwx", "cve_id": synthetic_cve,
        "summary": "Synthetic CIW integration fixture",
        "description": "Synthetic non-production advisory used to verify source provenance.",
        "type": "reviewed", "updated_at": updated_at.isoformat(),
        "published_at": updated_at.isoformat(), "withdrawn_at": None,
        "vulnerabilities": [{
            "package": {"ecosystem": "maven", "name": "example.fixture:smoke"},
            "vulnerable_version_range": ">= 1.0, < 2.0", "first_patched_version": "2.0",
        }],
    }

    def transport(url):
        assert url.startswith(f"{GHSA_URL}?")
        return SourceResponse([advisory] if "ecosystem=maven" in url else [])

    original_fetch = intel_sources.fetch_source
    def fetch_fixture(key, cursor, **options):
        return original_fetch(key, cursor, transport=transport, **options)

    monkeypatch.setattr(intel_sources, "fetch_source", fetch_fixture)
    monkeypatch.setattr(auth, "limit", lambda *_args: None)
    actor = uuid4()
    with engine().begin() as connection:
        connection.execute(users.insert().values(
            id=actor, login_key=f"fixture-{actor.hex}", password_hash="unused", active=True, role="admin",
        ))

    app.dependency_overrides[auth.session] = lambda: ({"role": "admin", "id": actor}, "fixture")
    try:
        with TestClient(app) as client:
            headers = {"Idempotency-Key": uuid4().hex}
            sync = "/api/v1/sources/github_advisory/sync"
            submitted = client.post(sync, headers=headers)
            assert submitted.status_code == 202, submitted.text
            assert client.post(sync, headers=headers).json() == submitted.json()
            assert client.post(sync, headers={"Idempotency-Key": uuid4().hex}).status_code == 409
            job_url = submitted.headers["Location"]
            job_id = submitted.json()["data"]["job_id"]
            with engine().begin() as connection:
                connection.execute(update(jobs).where(jobs.c.id == UUID(job_id)).values(state="dispatched"))
            run_job.run(job_id)
            job = client.get(job_url).json()["data"]
            assert job["state"] == "succeeded", job
            assert job["result_ref"]["complete"] is True

            path = f"/api/v1/vulnerabilities/{synthetic_cve}"
            detail = client.get(path)
            assert detail.status_code == 200, detail.text
            data = detail.json()["data"]
            assert data["title"] == advisory["summary"]
            assert data["claims"][0]["source_key"] == "github_advisory"
            assert data["field_provenance"]["fields"]["title"]
            snapshot = client.get(f"/api/v1/source-snapshots/{data['claims'][0]['snapshot_id']}").json()["data"]
            assert snapshot["sha256"] and "compressed_body" not in snapshot
            assert snapshot["disclosure_review"]["observations"] == []
            assert data["disclosure_check"] == {"reviewed": 1, "references_checked": 1, "total": 1,
                                                "snapshot_id": snapshot["id"]}
            assert client.get(f"{path}/revisions").json()["data"][0]["revision_no"] == 1

            component = data["ranges"][0]["component_id"]
            assert client.get(f"/api/v1/components/{component}").json()["data"]["name"] == "smoke"
            assert client.put(f"/api/v1/components/{component}/watch", json={"enabled": True}).status_code == 200
            summary = client.get("/api/v1/dashboard").json()["data"]
            assert summary["watched_matches"] >= 1
            assert client.get(f"/api/v1/vulnerabilities?component_id={component}").json()["data"]
            directory = "/api/v1/vulnerabilities"
            numbered = client.get(directory, params={"component_id": component, "q": synthetic_cve,
                                                     "page": 3, "limit": 10}).json()
            assert numbered["pagination"] == {"page": 1, "page_size": 10, "total": 1, "total_pages": 1}
            assert numbered["data"][0]["cve_id"] == synthetic_cve
            empty = client.get(directory, params={"component_id": component, "q": "absent page fixture",
                                                  "page": 1}).json()
            assert empty["pagination"]["total"] == 0 and not empty["data"]
            sources = client.get("/api/v1/sources").json()["data"]
            github = next(source for source in sources if source["key"] == "github_advisory")
            assert github["latest_job"]["id"] == job_id
            assert github["last_success_at"]
            assert github["coverage"]["coverage_complete"] is True
    finally:
        app.dependency_overrides.pop(auth.session)
