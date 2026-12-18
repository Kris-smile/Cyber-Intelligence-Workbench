from datetime import date
import os

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from sqlalchemy import func, select

from ciw import china_api
from ciw.china_evidence import china_disclosure_by_cve
from ciw.china_import import CURATED, ChinaAdvisory, import_advisories, load_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.intel_schema import disclosure_snapshot_reviews, source_records, source_snapshots, vulnerabilities
from ciw.schema import audit_events
from test_intel_store import db  # reuse the isolated PostgreSQL schema fixture


def fixture_advisory(**changes):
    values = {
        "source_key": "cnvd", "native_id": "CNVD-2099-00001", "title": "Synthetic CIW fixture",
        "published_at": "2099-01-02", "canonical_url": "https://www.cnvd.org.cn/flaw/show/CNVD-2099-00001",
    }
    return ChinaAdvisory.model_validate(dict(values, **changes))


@pytest.mark.parametrize("change", [
    {"source_key": "cnnvd"}, {"native_id": "CVE-2099-0001"},
    {"canonical_url": "https://www.cnvd.org.cn.attacker.invalid/flaw/show/CNVD-2099-00001"},
    {"canonical_url": "https://www.cnvd.org.cn/flaw/show/CNVD-2099-00002"},
    {"canonical_url": "https://www.cnvd.org.cn/flaw/show/CNVD-2099-00001?redirect=https://example.invalid"},
    {"canonical_url": "https://user@www.cnvd.org.cn/flaw/show/CNVD-2099-00001"},
    {"disclosures": [{"kind": "poc", "status": "public"}, {"kind": "poc", "status": "withdrawn"}]},
    {"disclosures": [{"kind": "poc", "status": "public", "evidence_location": "https://example.invalid/"}]},
    {"cve_id": "pending"}, {"payload": "invalid field"},
])
def test_import_rejects_invalid_metadata(change):
    with pytest.raises(ValidationError):
        fixture_advisory(**change)


def test_official_bulletins_keep_native_ids_and_source_attribution():
    foxmail, dotnet = load_advisories(CURATED)
    assert foxmail.cve_id is None and foxmail.disclosures == []
    assert foxmail.published_at == date(2025, 4, 10)
    assert dotnet.disclosures[0].kind == "poc" and dotnet.disclosures[0].status == "public"
    assert dotnet.disclosures[0].evidence_location == "bulletin_body"
    assert dotnet.cve_id and dotnet.canonical_url.startswith("https://www.cert.org.cn/")


def test_cnnvd_native_metadata_does_not_require_cve():
    item = fixture_advisory(source_key="cnnvd", native_id="CNNVD-209901-001",
                            canonical_url="https://www.cnnvd.org.cn/frontend/detail?id=fixture")
    assert item.cve_id is None


def test_legacy_disclosure_serialization_preserves_snapshot_identity():
    old = {"kind": "poc", "status": "reported"}
    for item in (old, {**old, "evidence_location": None}):
        fields = fixture_advisory(disclosures=[item]).model_dump(mode="json")
        assert fields["disclosures"] == [old]
        assert fields["cve_id"] is None and fields["source_updated_at"] is None


def test_reviews_follow_revisions_and_keep_late_evidence_in_history(db):
    cve_id = "CVE-2099-0001"

    def observed(day, status=None, location=None):
        item = {"kind": "poc", "status": status, "evidence_location": location}
        return fixture_advisory(cve_id=cve_id, source_updated_at=f"2099-02-{day:02}T12:00:00Z",
                                disclosures=[item] if status else [])

    with db.begin() as connection:
        china_advisory_snapshots.create(connection)
        audit_events.create(connection)
        for item in (observed(1), observed(2, "reported"), observed(3, "public", "bulletin_body"),
                     observed(5, "withdrawn", "bulletin_summary"), observed(4, "public", "bulletin_body")):
            assert import_advisories(connection, [item])["new_snapshots"] == 1
        latest = china_disclosure_by_cve(connection, [cve_id])[cve_id]
        assert len(latest) == 1 and latest[0]["status"] == "withdrawn"
        assert latest[0]["evidence_location"] == "bulletin_summary"
        removal = observed(6)
        assert import_advisories(connection, [removal])["new_snapshots"] == 1
        assert import_advisories(connection, [removal])["new_snapshots"] == 0
        assert china_disclosure_by_cve(connection, [cve_id])[cve_id] == []
        reviews = disclosure_snapshot_reviews.c
        assert sorted(connection.scalars(select(reviews.evidence_count))) == [0, 0, 1, 1, 1, 1]
        assert connection.scalar(select(reviews.evidence_count).join(
            source_records, source_records.c.current_snapshot_id == reviews.snapshot_id,
        )) == 0


def test_replaying_old_excerpt_keeps_new_section_when_timestamps_tie(db):
    old = {"kind": "poc", "status": "public"}
    original = fixture_advisory(cve_id="CVE-2099-0001", disclosures=[old])
    located = fixture_advisory(cve_id=original.cve_id, disclosures=[{**old, "evidence_location": "bulletin_summary"}])
    with db.begin() as connection:
        china_advisory_snapshots.create(connection)
        audit_events.create(connection)
        assert import_advisories(connection, [original, located, original])["new_snapshots"] == 2
        evidence = china_disclosure_by_cve(connection, [original.cve_id])[original.cve_id]
        assert len(evidence) == 1 and evidence[0]["evidence_location"] == "bulletin_summary"


def test_bounded_local_file(tmp_path):
    path = tmp_path / "oversized.json"
    path.write_bytes(b" " * 1_048_577)
    with pytest.raises(ValueError, match="exceeds"):
        load_advisories(path)


@pytest.mark.skipif(not os.environ.get("CIW_TEST_INTEL_STORE"), reason="requires an isolated PostgreSQL test schema")
def test_import_history_projection_search_and_source_evidence(db, monkeypatch):
    with db.begin() as connection:
        china_advisory_snapshots.create(connection)
        audit_events.create(connection)
        current = fixture_advisory()
        assert import_advisories(connection, [current])["new_snapshots"] == 1
        assert import_advisories(connection, [current])["new_snapshots"] == 0
        older = fixture_advisory(published_at="2099-01-01", cve_id="CVE-2099-0001")
        assert import_advisories(connection, [older])["new_snapshots"] == 1
        assert connection.scalar(select(func.count()).select_from(source_snapshots)) == 2
        assert connection.scalar(select(func.count()).select_from(vulnerabilities)) == 0
        assert connection.scalar(select(func.count()).select_from(audit_events)) == 2
    monkeypatch.setattr(china_api, "engine", lambda: db)
    app = FastAPI()
    app.include_router(china_api.router)
    app.dependency_overrides[china_api.expensive] = lambda: None
    client = TestClient(app)
    url = "/api/v1/china/advisories"
    row = client.get(url, params={"q": "Synthetic"}).json()["data"][0]
    assert row["native_id"] == current.native_id and row["cve_id"] is None
    assert row["disclosure_evidence"] == []
    assert client.get(url, params={"source": "cnnvd"}).json()["data"] == []
    assert len(client.get(f"{url}/{current.native_id}").json()["data"]["history"]) == 2
    revised = fixture_advisory(source_updated_at="2099-01-03T12:00:00Z", cve_id="CVE-2099-0001",
                               disclosures=[{"kind": "poc", "status": "public"}])
    second = fixture_advisory(source_key="cnnvd", native_id="CNNVD-209901-001",
                              canonical_url="https://www.cnnvd.org.cn/frontend/detail?id=fixture")
    with db.begin() as connection:
        import_advisories(connection, [revised, second])
        links = china_disclosure_by_cve(connection, [revised.cve_id])
        assert links[revised.cve_id][0]["source_url"] == revised.canonical_url
    updated = client.get(url, params={"q": revised.cve_id}).json()["data"]
    assert len(updated) == 1 and updated[0]["disclosure_evidence"][0]["status"] == "public"
    first_page = client.get(url, params={"limit": 1}).json()
    next_page = client.get(url, params={"limit": 1, "cursor": first_page["next_cursor"]}).json()
    assert next_page["data"][0]["id"] != first_page["data"][0]["id"]
    assert client.get(url, params={"q": "other", "cursor": first_page["next_cursor"]}).status_code == 400
    last_page = client.get(url, params={"page": 999, "limit": 1}).json()
    assert last_page["pagination"] == {"page": 2, "page_size": 1, "total": 2, "total_pages": 2}
    assert last_page["data"] == next_page["data"]
    current_page = client.get(url, params={"page": 1, "source": "cnvd"}).json()
    assert current_page["pagination"]["total"] == 1
    assert current_page["data"][0]["disclosure_evidence"][0]["status"] == "public"
    empty = client.get(url, params={"q": "no-such-advisory", "page": 7}).json()
    assert empty["pagination"] == {"page": 1, "page_size": 25, "total": 0, "total_pages": 0}
    assert empty["data"] == []
    assert client.get(url, params={"page": 1, "cursor": first_page["next_cursor"]}).status_code == 400
    assert client.get(url, params={"page": 0}).status_code == 422


def test_native_platforms_survive_export_and_empty_defaults_stay_compatible():
    from ciw.china_import import Disclosure
    from ciw.china_evidence import bulletin_observations
    value = Disclosure(kind="poc", status="reported", reference_platforms=["github", "exploit_db"])
    row, = bulletin_observations([value.model_dump(mode="json")])
    assert row["reference_platforms"] == ["exploit_db", "github"]
    assert "reference_platforms" not in Disclosure(kind="unknown", status="reported").model_dump()
