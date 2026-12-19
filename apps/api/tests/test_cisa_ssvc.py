from copy import deepcopy
from hashlib import sha256
import json
from zipfile import ZipFile

import pytest
from sqlalchemy import select

from ciw import intel_api
from ciw.china_schema import china_advisory_snapshots
from ciw.cve_release_import import release_records
from ciw.intel_schema import data_sources
from ciw.intel_sources import SourceBatch, _cve_record
from ciw.intel_store import ingest_batch
from ciw.public_poc import report_identifiers
from test_intel_sources import CVE, CURRENT, _cve
from test_intel_store import db


def sample():
    doc = _cve(CVE)
    metric = {"other": {"type": "ssvc", "content": {
        "id": CVE, "role": "CISA Coordinator", "timestamp": CURRENT,
        "version": "2.0.3", "options": [{"Exploitation": "poc"}],
    }}}
    doc["containers"]["adp"] = [{"providerMetadata": {"orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0"},
                                  "metrics": [metric]}]
    return doc


@pytest.mark.parametrize(("field", "value"), [
    ("options", [{"Exploitation": "active"}]), ("options", [{"Exploitation": "none"}]),
    ("id", "CVE-2099-22222"), ("role", "Other Coordinator"), ("version", "3.0.0"),
])
def test_only_supported_explicit_cisa_decision_counts(field, value):
    doc = sample()
    doc["containers"]["adp"][0]["metrics"][0]["other"]["content"][field] = value
    assert _cve_record(doc, CVE, None).cisa_poc_locator is None


def test_ssvc_latest_and_provider():
    doc = sample()
    adp = doc["containers"]["adp"][0]
    newer = deepcopy(adp["metrics"][0])
    newer["other"]["content"].update(timestamp="2025-04-01T00:00:00Z", options=[{"Exploitation": "none"}])
    adp["metrics"].insert(0, newer)
    assert _cve_record(doc, CVE, None).cisa_poc_locator is None
    adp["metrics"].pop(0)
    adp["providerMetadata"] = {"orgId": "untrusted", "shortName": "CISA-ADP"}
    assert _cve_record(doc, CVE, None).cisa_poc_locator is None


def test_verified_release_and_live_revision_keep_mentions_separate(tmp_path, db, monkeypatch):
    doc = sample()
    archive = tmp_path / "delta.zip"
    with ZipFile(archive, "w") as bundle:
        bundle.writestr(f"deltaCves/{CVE}.json", json.dumps(doc))
    with pytest.raises(ValueError, match="SHA-256"):
        list(release_records(archive, "0" * 64))
    parsed = tuple(release_records(archive, sha256(archive.read_bytes()).hexdigest()))
    with db.begin() as conn:
        china_advisory_snapshots.create(conn)
        for _ in range(2):
            ingest_batch(conn, "cve_program", SourceBatch(parsed, {}, False, {}), advance_cursor=False)
        assert report_identifiers(conn, [CVE]) == {CVE}
        assert conn.scalar(select(data_sources.c.cursor_version).where(data_sources.c.key == "cve_program")) == 0
    monkeypatch.setattr(intel_api, "engine", lambda: db)
    group, = intel_api.catalog_vulnerabilities(None, 1, 25)["data"]
    assert group["identifier"] == CVE and group["public_source_count"] == 1
    source, = intel_api.catalog_vulnerability_sources(CVE)["data"]
    assert {(s["kind"], s["status"], s["evidence_location"]) for s in source["observations"]} == {
        ("poc", "public", "cisa_ssvc"), ("unknown", "reported", "cna_references")}
    mentions = intel_api.international_mentions(CVE, "unknown", 1, 25)
    assert mentions["pagination"]["total"] == 1 and mentions["data"][0]["snapshot_id"] == source["snapshot_id"]
    assert intel_api.international_mentions(CVE, "poc", 1, 25)["data"] == []
    doc["cveMetadata"]["dateUpdated"] = "2025-04-01T00:01:00Z"
    doc["containers"]["adp"][0]["metrics"][0]["other"]["content"]["options"] = [{"Exploitation": "active"}]
    with db.begin() as conn:
        ingest_batch(conn, "cve_program", SourceBatch((_cve_record(doc, CVE, None),), {}, True, {}))
        assert report_identifiers(conn, [CVE]) == set()
