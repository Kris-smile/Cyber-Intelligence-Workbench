from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update

from ciw.china_import import CURATED, import_advisories, load_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.disclosure_excerpts import get_excerpts
from ciw.intel_schema import source_records, source_snapshots
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.schema import audit_events
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


@pytest.mark.parametrize("value", [
    "PoC 已公开 https://example.invalid", "PoC 已公开\n请另做其他分析", "PoC 已公开：token=x",
    "PoC 已公开" * 60, "PoC 已公开，脚本如附录。", " unrelated text ",
])
def test_excerpts_are_limited_to_short_status_text(value):
    with pytest.raises(ValidationError):
        fixture_advisory(disclosure_excerpt={"locator": "bulletin_body", "value": value})


def test_review_excerpt_is_optional_and_does_not_change_legacy_snapshot_encoding():
    first, current = load_advisories(CURATED)
    assert first.disclosure_excerpt is None and "disclosure_excerpt" not in first.model_dump(mode="json")
    assert current.disclosure_excerpt.value == "漏洞技术细节与PoC已公开"
    with pytest.raises(ValidationError):
        fixture_advisory(disclosure_excerpt={"locator": "unknown_section", "value": current.disclosure_excerpt.value})


def test_snapshot_excerpt_identity_survives_replay_and_respects_edition_and_retention(db):
    old = fixture_advisory()
    new = fixture_advisory(disclosure_excerpt={"locator": "bulletin_body", "value": "PoC尚未公开"})
    with db.begin() as connection:
        china_advisory_snapshots.create(connection)
        audit_events.create(connection)
        current = select(source_records.c.current_snapshot_id).where(source_records.c.external_key == old.native_id)
        import_advisories(connection, [old])
        old_snapshot = connection.scalar(current)
        assert get_excerpts(connection, old_snapshot) == []
        import_advisories(connection, [new])
        new_snapshot = connection.scalar(current)
        found, = get_excerpts(connection, new_snapshot)
        assert found == {"id": found["id"], "field": "disclosure_excerpt", "snapshot_id": str(new_snapshot),
                         "value": "PoC尚未公开", "source_key": "cnvd", "locator": "bulletin_body"}
        assert len(found["id"]) == 64
        assert new_snapshot != old_snapshot and not get_excerpts(connection, old_snapshot)
        assert import_advisories(connection, [old, new])["new_snapshots"] == 0
        assert get_excerpts(connection, new_snapshot) == [found]
        connection.execute(update(source_snapshots).where(source_snapshots.c.id == new_snapshot)
                           .values(compressed_body=None, purged_at=START))
        assert get_excerpts(connection, new_snapshot) == []

        status = "A public proof of concept may be available."
        # A line wrap must never detach a negation from the rest of a statement.
        claim = Claim(CVE, "description", f"There is no\npublic proof of concept. {status}", "/description")
        for i, key in enumerate(("cve_program", "github_advisory")):
            source_record = record(f"fixture-{key}", START + timedelta(days=i), claim)
            ingest_batch(connection, key, SourceBatch((source_record,)))
            snapshot = connection.scalar(select(source_records.c.current_snapshot_id)
                                         .where(source_records.c.external_key == source_record.external_key))
            candidates = get_excerpts(connection, snapshot)
            if key == "cve_program":
                item, = candidates
                assert item["value"] == status and item["locator"] == "snapshot_field"
                assert item["source_key"] == key and item["snapshot_id"] == str(snapshot)
            else:
                assert candidates == []
