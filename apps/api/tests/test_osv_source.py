"""OSV export contracts using only synthetic fixtures."""
from datetime import UTC, datetime
import json

import pytest

from ciw import osv_source as osv
from ciw.intel_sources import SourceError

WHEN = "2099-01-01T00:00:00Z"


def message(identifier):
    return json.dumps({"id": identifier, "modified": WHEN, "aliases": ["CVE-2099-12345"],
        "summary": "synthetic advisory", "affected": [{"package": {"ecosystem": "Maven", "name": "test:widget"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"},
                                                    {"introduced": "3.1"}, {"last_affected": "3.3"}]}]}],
        "references": [{"url": "https://example.invalid"}]}).encode()


def test_resume_ties_reordered_index_and_commit_after_both_ecosystems(monkeypatch):
    monkeypatch.setattr(osv, "BATCH_SIZE", 1)
    index = f"{WHEN},SYNTHETIC-A\n{WHEN},SYNTHETIC-B\n".encode()

    def read(eco, name):
        if name == "modified_id.csv":
            return index if eco == "Maven" else b"2060-01-01T12:00:00Z,SYNTHETIC-C"
        return message(name[:-5])

    cursor = {"start": WHEN, "end": WHEN}
    first = osv.fetch_osv(cursor, transport=read)
    assert not first.complete and first.records[0].external_key == "SYNTHETIC-B"
    second = osv.fetch_osv(first.cursor, transport=read)
    assert not second.complete and second.records[0].external_key == "SYNTHETIC-A"
    third = osv.fetch_osv(second.cursor, transport=read)
    assert third.complete and third.cursor == {"watermark": WHEN}
    row = first.records[0]
    assert row.cve_ids == ("CVE-2099-12345",)
    assert [r.raw_range for r in row.ranges] == ["< 2.0", ">= 3.1, <= 3.3"]
    assert b"example.invalid" not in row.raw_body


def test_osv_validates_record_and_index():
    with pytest.raises(SourceError, match="source_record_mismatch"):
        osv.advisory(message("SYNTHETIC-B"), "SYNTHETIC-A")
    when = datetime.fromisoformat(WHEN).astimezone(UTC)
    with pytest.raises(SourceError, match="invalid_schema"):
        osv.index_page(f"{WHEN},../unexpected".encode(), when, when, None)
    with pytest.raises(SourceError, match="source_incomplete_catalog"):
        osv.index_page(b"", when, when, None)
    with pytest.raises(SourceError, match="url_blocked"):
        osv.export_bytes("Maven", "../outside.json")
