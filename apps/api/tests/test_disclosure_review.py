from datetime import timedelta

import pytest
from sqlalchemy import delete, func, select

from ciw.china_import import import_advisories
from ciw.china_schema import china_advisory_snapshots
from ciw.disclosure_review import REVIEW_VERSION, backfill_batch, get_review_coverage
from ciw.intel_schema import disclosure_snapshot_reviews, intelligence_claims, source_records, source_snapshots
from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.schema import audit_events
from test_china_advisories import fixture_advisory
from test_intel_store import CVE, START, db, record


def test_partial_backfill_resumes_without_changing_evidence_or_the_current_snapshot(db):
    reviews = disclosure_snapshot_reviews
    older = record(CVE, START, Claim(CVE, "public_disclosure", {
        "identity_key": f"cve_program:{CVE}:disclosure", "kind": "unknown", "status": "reported",
    }, "/disclosure_status"))
    newer = record(CVE, START + timedelta(days=1), Claim(CVE, "title", "Later fixture", "/title"))
    with db.begin() as connection:
        china_advisory_snapshots.create(connection)
        audit_events.create(connection)
        ingest_batch(connection, "cve_program", SourceBatch((newer, older)))
        import_advisories(connection, [fixture_advisory(disclosures=[{"kind": "poc", "status": "public"}])])
        source_snap = select(source_records.c.current_snapshot_id).where(source_records.c.external_key == CVE)
        current_id = connection.scalar(source_snap)
        claim_count = connection.scalar(select(func.count()).select_from(intelligence_claims))
        assert get_review_coverage(connection)["cve_program"]["with_evidence"] == 1
        # Simulate a 0007 database just upgraded: all pre-existing evidence and projections survive.
        connection.execute(delete(reviews))
    with db.begin() as connection:
        assert backfill_batch(connection, 1, "cve_program") == (1, 1)
        coverage = get_review_coverage(connection)
        assert coverage["cve_program"]["total_snapshots"] == 2
        assert coverage["cve_program"]["reviewed_snapshots"] == 1
        assert coverage["cnvd"]["reviewed_snapshots"] == 0
        assert coverage["cnnvd"]["last_reviewed_at"] is None

    with pytest.raises(RuntimeError, match="interrupted"):
        with db.begin() as connection:
            assert backfill_batch(connection, 1) == (1, 1)
            raise RuntimeError("interrupted")
    with db.begin() as connection:
        assert backfill_batch(connection, 100) == (2, 2)
        rows = set(connection.execute(select(reviews)))
        assert backfill_batch(connection, 100) == (0, 0)
        assert set(connection.execute(select(reviews))) == rows
        assert len(rows) == 3
        coverage = get_review_coverage(connection)
        assert coverage["cve_program"]["with_evidence"] == coverage["cnvd"]["with_evidence"] == 1
        assert coverage["cve_program"]["review_version"] == REVIEW_VERSION
        assert coverage["cve_program"]["reviewed_snapshots"] == 2
        assert coverage["cnvd"]["reviewed_snapshots"] == 1
        assert connection.scalar(source_snap) == current_id
        assert connection.scalar(select(reviews.c.evidence_count).where(reviews.c.snapshot_id == current_id)) == 0
        assert connection.scalar(select(func.count()).select_from(source_snapshots)) == 3
        assert connection.scalar(select(func.count()).select_from(intelligence_claims)) == claim_count
