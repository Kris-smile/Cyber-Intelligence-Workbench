from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.intel_schema import source_snapshots
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.research_digest import digest
from ciw.schema import audit_events
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, db, record


@pytest.fixture
def conn(db):
    with db.begin() as c:
        audit_events.create(c)
        china_advisory_snapshots.create(c)
        yield c


def test_dedup_explicit_mapping_pagination_and_two_clocks(conn):
    now = datetime.now(UTC)
    old = now - timedelta(days=20)
    same = "CVE-2099-10002"
    initial = record(CVE, old, Claim(CVE, "title", "First title", "/title"))
    affected = Claim(CVE, "affected_range", {"ecosystem": "maven", "package": "test:digest", "raw_range": "< 2"}, "/range")
    ingest_batch(conn, "cve_program", SourceBatch((initial,)), now=old)
    updated = record(CVE, old + timedelta(days=1), Claim(CVE, "title", "Updated fixture", "/title"), affected)
    other = record(same, old, Claim(same, "title", "Another fixture", "/title"))
    ingest_batch(conn, "cve_program", SourceBatch((updated, other)), now=now)
    import_advisories(conn, [fixture_advisory(cve_id=CVE, disclosures=[{"kind":"poc","status":"public"},
                                                                          {"kind":"exp","status":"withdrawn"}])])
    end = datetime.now(UTC) + timedelta(seconds=1)
    result = digest(conn, 48, 1, 1, end)
    assert (result["total"], result["total_pages"]) == (2, 2)
    item, = result["items"]
    assert item["identifier"] == CVE and item["cve_id"] == CVE
    assert item["title"] == "Updated fixture" and item["detail_path"] == "#/vulnerabilities/" + CVE
    assert item["components"][0]["name"] == "digest"
    assert sorted((e["kind"], e["status"]) for e in item["observations"]) == [("exp","withdrawn"), ("poc","public")]
    assert "disclosure_change" in item["changes"]
    assert item["source_key"] == "cnvd" and item["upstream_updated_at"] != item["observed_at"]
    item, = digest(conn, 48, 3, 1, end)["items"]
    assert item["identifier"] == same and item["observations"] == []


def test_native_bulletin_is_distinct_and_rolls_outside_window(conn):
    import_advisories(conn, [fixture_advisory(cve_id=None, disclosures=[{"kind":"exp","status":"reported"}])])
    fetched = conn.scalar(select(source_snapshots.c.fetched_at))
    later = fetched + timedelta(hours=50)
    assert digest(conn, 48, 1, 15, later)["total"] == 0
    item, = digest(conn, 72, 1, 15, later)["items"]
    assert item["identifier"] == "CNVD-2099-00001" and item["cve_id"] is None
    assert item["observations"][0]["status"] == "reported"
    assert item["detail_path"].endswith("/china/" + item["identifier"])
    assert item["source_url"] == fixture_advisory().canonical_url

def test_repeated_status_is_distinct_from_withdrawal(conn):
    now = datetime.now(UTC)
    reported = {"identity_key":"fixture:digest", "kind":"exp", "status":"reported"}
    def write(day, value, title):
        date = now + timedelta(days=day)
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, date,
            Claim(CVE, "title", title, "/title"), Claim(CVE, "public_disclosure", value, "/references")),)), now=date)
    write(-6, reported, "Initial fixture")
    write(-1, reported, "Editorial revision")
    entry, = digest(conn, 48, 1, 15, now)["items"]
    assert "disclosure_change" not in entry["changes"] and entry["observations"][0]["status"] == "reported"
    write(0, {**reported, "status":"withdrawn"}, "Retraction")
    entry, = digest(conn, 48, 1, 15, now + timedelta(minutes=1))["items"]
    assert "disclosure_change" in entry["changes"] and entry["observations"][0]["status"] == "withdrawn"


def test_recent_upstream_filter_excludes_old_local_imports(conn):
    now = datetime.now(UTC)
    old = now - timedelta(days=100)
    old_item = record(CVE, old, Claim(CVE, "title", "Archive fixture", "/title"))
    ingest_batch(conn, "cve_program", SourceBatch((old_item,)), now=now)
    later = now + timedelta(seconds=1)
    assert digest(conn, 48, 1, 15, later)["total"] == 1
    assert digest(conn, 48, 1, 15, later, recent_only=True)["total"] == 0


def test_source_impact_dimensions_are_version_specific():
    from ciw.impact import impact_dimensions
    text = "机密性影响高、完整性影响低、可用性影响无"
    assert impact_dimensions("CVSS:3.1/C:H/I:L/A:N") == text
    assert impact_dimensions("CVSS:4.0/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H") == text
    assert impact_dimensions("CVSS:3.1/AV:N") is None


def test_publication_filter_counts_before_paging_and_excludes_old_revisions(conn):
    now = datetime.now(UTC)
    end = now + timedelta(minutes=1)
    old = now - timedelta(days=12)
    ids = ["CVE-2099-10005", "CVE-2099-10006", "CVE-2099-10007"]
    for identifier, published in zip(ids, [old, now, now], strict=True):
        item = record(identifier, now, Claim(identifier, "title", "Edited advisory", "/title"),
                      Claim(identifier, "published_at", published.isoformat(), "/published"))
        ingest_batch(conn, "cve_program", SourceBatch((item,)), now=now)
    conflict = record("GHSA-fake", now, Claim(ids[2], "published_at", old.isoformat(), "/published"))
    ingest_batch(conn, "github_advisory", SourceBatch((conflict,)), now=now)
    assert digest(conn, 48, 1, 1, end, recent_only=True)["total"] == 3
    result = digest(conn, 48, 2, 1, end, published_only=True)
    assert (result["total"], result["total_pages"], result["page"], result["published_only"]) == (1, 1, 1, True)
    fresh, = result["items"]
    assert fresh["identifier"] == ids[1] and fresh["publication_precision"] == "datetime"
    assert fresh["published_at"] == now.isoformat()


def test_native_publication_uses_complete_source_local_day(conn):
    from zoneinfo import ZoneInfo

    zone = ZoneInfo("Asia/Shanghai")
    now = datetime.now(zone)
    end = now.replace(hour=12, minute=0, second=0, microsecond=0) + timedelta(days=1)
    for offset in (-1, 0, 1):
        native = f"CNVD-2099-{offset + 12:05d}"
        import_advisories(conn, [fixture_advisory(native_id=native, cve_id=None,
            published_at=(now + timedelta(days=offset)).date(), canonical_url=f"https://www.cnvd.org.cn/flaw/show/{native}")])
    result = digest(conn, 48, 1, 10, end.astimezone(UTC), published_only=True)
    item, = result["items"]
    assert item["identifier"] == "CNVD-2099-00012"
    assert item["publication_precision"] == "date" and item["published_at"] == now.date().isoformat()


def test_kev_catalog_release_cannot_date_a_cve(conn):
    now = datetime.now(UTC)
    batch = SourceBatch((record("__catalog__", now), record(CVE, now, Claim(CVE, "kev_status","listed","/kev"))),
                        complete=True)
    ingest_batch(conn, "cisa_kev", batch, now=now)
    end = now + timedelta(minutes=1)
    result = digest(conn, 48, 1, 15, end)
    item, = result["items"]
    assert item["upstream_updated_at"] is None and item["published_at"] is None
    assert digest(conn, 48, 1, 15, end, recent_only=True)["total"] == 0
    assert digest(conn, 48, 1, 15, end, published_only=True)["total"] == 0
