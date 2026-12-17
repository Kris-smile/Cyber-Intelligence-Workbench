from datetime import timedelta

from ciw.intel_store import Claim, SourceBatch, ingest_batch
from ciw.inventory_rules import rule_for
from test_intel_store import CVE, START, db, record


def test_pinned_rule_uses_then_current_assertions_and_disputed_ranges(db):
    with db.begin() as conn:
        def observation(value):
            return Claim(CVE, "affected_range", {"ecosystem": "maven", "package": "org.example:widget",
                         "raw_range": value}, "/ranges/0")
        ingest_batch(conn, "cve_program", SourceBatch((record(CVE, START, observation("< 2")),)), now=START)
        first = rule_for(conn, CVE)
        assert first["ranges"][0]["all"] == [{"operator":"<","version":"2"}]
        assert first["ranges"][0]["source"] == "cve_program"
        later = START + timedelta(minutes=10)
        ingest_batch(conn, "github_advisory", SourceBatch((record("GHSA-fixture", later, observation("< 1.9")),)),
                     now=later)
        assert rule_for(conn, CVE, 1) == first
        current = rule_for(conn, CVE)
        assert current["unassessed_ranges"] == 2 and current["ranges"] == []
