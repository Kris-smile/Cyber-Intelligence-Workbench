from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError
import pytest

from ciw import auth
from ciw.main import app, session


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(auth, "limit", lambda *_args: None)
    monkeypatch.setattr(auth, "verify_origin", lambda _request: None)
    with TestClient(app) as client:
        yield client


def test_health_and_request_id(client):
    response = client.get("/health/live")
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Request-ID"]


def test_invalid_credentials_have_standard_error(client, monkeypatch):
    monkeypatch.setattr(auth, "authenticate", lambda *_args: None)
    response = client.post("/api/v1/session", json={"login": "fixture", "password": "synthetic"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"
    assert response.json()["error"]["request_id"] == response.headers["X-Request-ID"]


def test_validation_omits_input(client):
    response = client.post("/api/v1/session", json={"login": "fixture", "password": "a" * 257})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_input"
    assert "a" * 257 not in response.text


def test_redis_outage_returns_503(client, monkeypatch):
    def unavailable(*_args):
        raise ConnectionError("synthetic dependency outage")

    monkeypatch.setattr(auth, "limit", unavailable)
    response = client.get("/api/v1/session")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "dependency_unavailable"


def test_analyst_cannot_submit_internal_job(client):
    app.dependency_overrides[session] = lambda: ({"role": "analyst"}, "synthetic")
    try:
        response = client.post("/api/v1/jobs/synthetic", json={}, headers={"Idempotency-Key": "fixture"})
        assert response.status_code == 403
    finally:
        app.dependency_overrides.pop(session)
