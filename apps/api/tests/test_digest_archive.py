from datetime import UTC, datetime, time

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import update

from ciw import auth, digest_archive
from ciw.china_schema import china_advisory_snapshots
from ciw.report_schema import workspace_settings
from ciw.schema import audit_events
from test_intel_store import db


def test_empty_edition_is_atomic_daily_and_obeys_timezone(db, tmp_path, monkeypatch):
    with db.begin() as c:
        workspace_settings.create(c)
        china_advisory_snapshots.create(c)
        audit_events.create(c)
        c.execute(workspace_settings.insert().values(singleton=True, timezone="Asia/Shanghai",
                  daily_time=time(8), schedule_enabled=True))
    monkeypatch.setenv("CIW_DIGEST_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(digest_archive, "engine", lambda: db)
    digest_archive.archive_due(datetime(2026, 12, 17, 23, 59, tzinfo=UTC))
    assert list(tmp_path.iterdir()) == []
    after = datetime(2026, 12, 18, 0, 0, tzinfo=UTC)
    digest_archive.archive_due(after)
    file = tmp_path / "2026-12-18.md"
    assert "本期选取 0 条" in file.read_text()
    stamp = file.stat().st_mtime_ns
    digest_archive.archive_due(after)
    assert file.stat().st_mtime_ns == stamp
    with db.begin() as c:
        c.execute(update(workspace_settings).values(schedule_enabled=False))
    digest_archive.archive_due(after.replace(day=19))
    assert [file] == list(tmp_path.iterdir())


def test_archive_reader_returns_saved_editions_and_filters_dates(tmp_path, monkeypatch):
    app = FastAPI()
    app.include_router(digest_archive.router)
    monkeypatch.setenv("CIW_DIGEST_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    base = "/api/v1/research-digest/archives"
    with TestClient(app) as client:
        assert client.get(base).status_code == 401
        assert client.get(base + "/2026-12-17.md").status_code == 401
        app.dependency_overrides[auth.session] = lambda: ({"id": "reader", "role": "analyst"}, "fixture")
        assert client.get(base).json()["data"] == []
        body = "# 当时保存的合成简报\r\n".encode()
        (tmp_path / "2026-12-17.md").write_bytes(body)
        (tmp_path / "2026-12-18.md").write_text("# 第二天")
        (tmp_path / "2026-12-19.md").symlink_to(tmp_path / "2026-12-17.md")
        (tmp_path / "2026-12-20.md").mkdir()
        (tmp_path / "2026-02-30.md").touch()
        (tmp_path / "temporary").touch()
        response = client.get(base, params={"page": 3, "limit": 1})
        assert response.json() == {"data": ["2026-12-17"],
            "pagination": {"page": 2, "total_pages": 2, "total": 2, "page_size": 1}}
        assert client.get(base).json()["data"] == ["2026-12-18", "2026-12-17"]
        assert client.get(base, params={"date": "2026-12-17"}).json()["data"] == ["2026-12-17"]
        assert client.get(base, params={"date": "2026-12-16"}).json()["data"] == []
        assert client.get(base, params={"date": "2026-02-30"}).status_code == 422
        for day in ("16", "19", "20"):
            assert client.get(base + f"/2026-12-{day}.md").status_code == 404
        saved = client.get(base + "/2026-12-17.md")
        assert saved.status_code == 200 and saved.content == body
        assert 'filename="2026-12-17.md"' in saved.headers["content-disposition"]
        monkeypatch.setenv("CIW_DIGEST_ARCHIVE_DIR", str(tmp_path / "missing-directory"))
        assert client.get(base).status_code == 503
        assert client.get(base + "/2026-12-17.md").status_code == 503
