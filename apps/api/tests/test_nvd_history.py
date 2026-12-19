from datetime import UTC, date, datetime, timedelta
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select, update

from ciw import auth, intel_api, nvd_history, nvd_quota
from ciw.intel_schema import data_sources, source_snapshots
from ciw.intel_sources import SourceError, SourceResponse, nvd_published_page
from ciw.main import app
from ciw.report_schema import workspace_settings
from test_intel_sources import nvd_entry
from test_intel_store import db


def page(start, end, offset, identifiers, total):
    def request(url):
        query = parse_qs(urlsplit(url).query)
        assert "lastModStartDate" not in query and query["startIndex"] == [str(offset)]
        assert datetime.fromisoformat(query["pubStartDate"][0]) == start
        assert datetime.fromisoformat(query["pubEndDate"][0]) == end
        items = []
        for cve in identifiers:
            item = nvd_entry(cve)
            item["cve"]["published"] = start.isoformat()
            item["cve"]["lastModified"] = end.isoformat()
            item["cve"]["references"] = [{"tags": ["Proof-of-Concept"], "url": "https://example.invalid/fixture"}]
            items.append(item)
        return SourceResponse({"startIndex": offset, "totalResults": total, "vulnerabilities": items})
    return nvd_published_page(start, end, offset, request=request)


def test_descending_publication_months_resume_and_preserve_live_cursor(db, monkeypatch):
    cutoff = datetime.now(UTC).replace(year=2099, month=1, day=16, microsecond=123000)
    def scan(fetch, now=cutoff):
        return nvd_history.collect_page(db, fetch=fetch, now=now)
    with db.begin() as conn:
        workspace_settings.create(conn)
        conn.execute(workspace_settings.insert().values(singleton=True, intel_auto_sync=False))
        conn.execute(update(data_sources).where(data_sources.c.key == "nvd").values(
            cursor={"watermark": "live"}, coverage={"mode": "nvd_modified"}, cursor_version=7))
    scan(lambda *_: (_ for _ in ()).throw(AssertionError("disabled")))
    with db.begin() as conn:
        assert nvd_history.history_rows(conn) == []
        conn.execute(update(workspace_settings).values(intel_auto_sync=True))

    cve1, cve2 = "CVE-2099-11111", "CVE-2099-11112"
    scan(lambda s, e, i: page(s, e, i, [cve1], 2))
    def limited(*args):
        raise SourceError("source_rate_limited", True, 120)
    scan(limited)
    with db.connect() as conn:
        row, = nvd_history.history_rows(conn)
        assert (row["next_index"], row["checked"], row["poc"], row["exp"]) == (1, 1, 1, 0)
        assert row["last_error"] == "source_rate_limited" and not row["completed_at"]
    assert scan(lambda *_: pytest.fail("fetched before the retry deadline"), now=datetime.now(UTC)) == 60
    # A shifted page repeats the first identifier. It must not seal the month.
    scan(lambda s, e, i: page(s, e, i, [cve1], 2))
    with db.connect() as conn:
        row, = nvd_history.history_rows(conn)
        assert row["last_error"] == "history_page_shift" and row["checked"] == row["next_index"] == 0
    scan(lambda s, e, i: page(s, e, i, [cve1, cve2], 2))
    def previous(start, end, offset):
        assert start == datetime(2098, 12, 1, tzinfo=UTC)
        assert end == datetime(2099, 1, 1, tzinfo=UTC) - timedelta(milliseconds=1)
        return page(start, end, offset, [], 0)
    scan(previous)
    with db.connect() as conn:
        jan, dec = nvd_history.history_rows(conn)
        assert jan["window_end"] == cutoff and jan["poc"] == jan["checked"] == 2
        assert jan["month"] == date(2099, 1, 1) and jan["completed_at"] and dec["completed_at"] and dec["total"] == 0
        assert conn.scalar(select(func.count()).select_from(source_snapshots)) == 2
        src = conn.execute(select(data_sources).where(data_sources.c.key == "nvd")).mappings().one()
        assert (src["coverage"], src["cursor_version"], src["last_success_at"]) == ({"mode": "nvd_modified"}, 7, None)
        assert src["cursor"] == {"watermark": "live"}
    monkeypatch.setattr(intel_api, "engine", lambda: db)
    monkeypatch.setattr(auth, "limit", lambda *_: None)
    with TestClient(app) as client:
        url = "/api/v1/sources/nvd/history"
        assert client.get(url).status_code == 401
        monkeypatch.setitem(app.dependency_overrides, auth.session, lambda: ({"id": "fixture", "role": "analyst"}, "fixture"))
        months = client.get(url).json()["data"]
        assert [r["month"] for r in months] == ["2099-01-01", "2098-12-01"]
        assert all(r["auto_sync_enabled"] for r in months)
        with db.begin() as conn:
            conn.execute(update(data_sources).where(data_sources.c.key == "nvd").values(enabled=False))
        assert not client.get(url).json()["data"][0]["auto_sync_enabled"]
        scan(lambda *_: pytest.fail("fetched while NVD was disabled"))


def test_nvd_quota_waits_for_shared_slot_and_propagates_retry(monkeypatch):
    redis = Mock()
    pauses = []
    monkeypatch.setattr(nvd_quota, "cache", lambda: redis)
    monkeypatch.setattr(nvd_quota, "sleep", pauses.append)
    redis.eval.side_effect = [1500, 0, 8123, RedisConnectionError()]
    nvd_quota.acquire()
    assert pauses == [1.5]
    with pytest.raises(SourceError) as limited:
        nvd_quota.acquire()
    assert (limited.value.code, limited.value.retry_after) == ("source_rate_limited", 9)
    with pytest.raises(SourceError) as unavailable:
        nvd_quota.acquire()
    assert unavailable.value.code == "source_quota_unavailable"
    redis.eval.side_effect = None
    nvd_quota.postpone(90)
    redis.eval.assert_called_with(nvd_quota.POSTPONE, 1, nvd_quota.KEY, 90000)


def test_oversized_nvd_history_page_retries_smaller_at_same_offset():
    start, end = datetime(2099, 1, 1, tzinfo=UTC), datetime(2099, 1, 17, tzinfo=UTC)
    sizes = []
    item = nvd_entry("CVE-2099-11111")
    item["cve"]["published"] = start.isoformat()

    def request(url):
        params = parse_qs(urlsplit(url).query)
        assert params["startIndex"] == ["200"]
        sizes.append(int(params["resultsPerPage"][0]))
        if len(sizes) == 1:
            raise SourceError("source_response_too_large")
        return SourceResponse({"startIndex": 200, "totalResults": 201, "vulnerabilities": [item]})

    records, total = nvd_published_page(start, end, 200, request=request)
    assert sizes == [100, 50] and total == 201 and len(records) == 1
    item["cve"]["published"] = (end + timedelta(milliseconds=1)).isoformat()
    with pytest.raises(SourceError) as outside:
        nvd_published_page(start, end, 200, request=request)
    assert outside.value.code == "source_record_mismatch"
