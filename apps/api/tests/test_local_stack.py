import os
import time
from uuid import uuid4

from httpx import Client
import pytest


@pytest.mark.skipif(not os.getenv("CIW_IT_URL"), reason="requires a local CIW test stack")
def test_login_job_retries_and_logout():
    origin = os.environ["CIW_IT_URL"]
    with Client(base_url=origin, headers={"Origin": origin}, timeout=5) as client:
        assert client.get("/health/ready").status_code == 200
        assert client.get("/api/v1/session").status_code == 401
        response = client.post("/api/v1/session", json={
            "login": os.environ["CIW_E2E_LOGIN"], "password": os.environ["CIW_E2E_PASSWORD"],
        })
        assert response.status_code == 200, response.text
        csrf = response.json()["data"]["csrf_token"]
        assert client.delete("/api/v1/session").status_code == 403

        for mode in ("retry_once", "expire_once"):
            headers = {"X-CSRF-Token": csrf, "Idempotency-Key": uuid4().hex}
            first = client.post("/api/v1/jobs/synthetic", json={"mode": mode}, headers=headers)
            assert first.status_code == 202, first.text
            second = client.post("/api/v1/jobs/synthetic", json={"mode": mode}, headers=headers)
            assert second.json() == first.json()
            conflict = client.post("/api/v1/jobs/synthetic", json={"mode": "success"}, headers=headers)
            assert conflict.status_code == 409

            url = first.headers["Location"]
            deadline = time.monotonic() + 50
            while time.monotonic() < deadline:
                job = client.get(url).json()["data"]
                if job["state"] in {"succeeded", "failed"}:
                    break
                time.sleep(1)
            assert job["state"] == "succeeded", job
            assert job["attempt_count"] == 2

        assert client.delete("/api/v1/session", headers={"X-CSRF-Token": csrf}).status_code == 204
        assert client.get("/api/v1/session").status_code == 401
