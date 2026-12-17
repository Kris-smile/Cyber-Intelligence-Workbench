from datetime import UTC, datetime, time

from sqlalchemy import update

from ciw import digest_archive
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
