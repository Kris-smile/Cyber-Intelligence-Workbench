"""Persistence regressions against an isolated schema on a local test database."""

from datetime import UTC, datetime, timedelta
from gzip import decompress
import json
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, func, select

from ciw.config import engine
from ciw.ai_schema import TABLES as AI_TABLES
from ciw.disclosure import advisory_url, disclosure_by_cve
from ciw.intel_schema import (
    TABLES, affected_ranges, artifact_revisions, data_sources, disclosure_snapshot_reviews, intelligence_claims, public_artifacts,
    source_records, source_snapshots,
    vulnerabilities, vulnerability_revisions,
)
from ciw.intel_sources import (
    AdvisoryRecord, CvssObservation, EpssObservation, RangeObservation, SourceBatch as AdapterBatch,
)
from ciw.intel_store import (
    Claim, IngestConflict, SourceBatch, SourceRecord, ingest_batch, normalize_component, normalize_range,
)
from ciw.schema import jobs, users

CVE = "CVE-2099-10001"
START = datetime(2099, 1, 1, tzinfo=UTC)
SOURCES = ("cve_program", "cisa_kev", "github_advisory", "nvd", "epss")


@pytest.fixture
def db():
    if not os.getenv("CIW_TEST_INTEL_STORE"):
        pytest.skip("requires a writable local PostgreSQL test database")
    original = engine()
    schema = f"ciw_test_{uuid4().hex}"
    with original.begin() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    fixture_engine = create_engine(original.url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        with fixture_engine.begin() as connection:
            users.metadata.create_all(connection, tables=(users, jobs, *TABLES, *AI_TABLES))
            connection.execute(data_sources.insert(), [
                {"id": uuid4(), "key": source, "kind": "fixture",
                 "base_url": "https://example.invalid", "cadence_seconds": 60}
                for source in SOURCES
            ])
        yield fixture_engine
    finally:
        fixture_engine.dispose()
        with original.begin() as connection:
            connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')


def record(key, when, *claims):
    body = repr(claims).encode()
    return SourceRecord(key, "https://example.invalid", body, claims, when)


def current(db):
    with db.connect() as connection:
        return connection.execute(
            select(vulnerability_revisions).join(
                vulnerabilities, vulnerabilities.c.current_revision_id == vulnerability_revisions.c.id
            ).where(vulnerabilities.c.cve_id == CVE)
        ).mappings().one()


def test_epss_observations_preserve_scores_after_missing_or_late_updates(db):
    def batch(when, probability):
        as_of = when.date().isoformat()
        score = EpssObservation(probability, 0.8, as_of)
        item = AdvisoryRecord(CVE, "https://api.first.org/data/v1/epss?cve=" + CVE,
                              as_of, when, json.dumps({"epss": vars(score)}).encode(), (CVE,), epss=score)
        return AdapterBatch((item,), {"completed_date": as_of}, True, {"mode": "epss_inventory"})
    later = START + timedelta(days=1)
    with db.begin() as connection:
        ingest_batch(connection, "nvd", SourceBatch((record(CVE, START, Claim(CVE, "description", "Fixture", "/description")),)))
        newest = batch(later, 0.5)
        assert ingest_batch(connection, "epss", newest)["revisions"] == 1
        assert ingest_batch(connection, "epss", newest)["revisions"] == 0
        ingest_batch(connection, "epss", batch(START, 0.1))
        ingest_batch(connection, "epss", AdapterBatch((), {"completed_date": "2099-01-03"}, True, {}))
    revision = current(db)
    assert revision["description"] == "Fixture"
    assert revision["projection"]["epss"] == {"date": "2099-01-02", "probability": 0.5, "percentile": 0.8}
    assert revision["projection"]["fields"]["epss"]


def test_nvd_rejection_uses_cve_program_as_lifecycle_authority(db):
    item = AdvisoryRecord(CVE, "https://nvd.nist.gov/vuln/detail/" + CVE, "1", START,
                          b'{"vulnStatus":"Rejected"}', (CVE,), withdrawn=True)
    with db.begin() as connection:
        ingest_batch(connection, "nvd", AdapterBatch((item,), {}, True, {}))
    assert current(db)["lifecycle_status"] == "rejected"
    with db.begin() as connection:
        ingest_batch(connection, "cve_program", SourceBatch((record(
            CVE, START, Claim(CVE, "lifecycle_status", "published", "/meta/state"),
        ),)))
    revision = current(db)
    assert revision["lifecycle_status"] == "published"
    assert revision["projection"]["conflicts"]["lifecycle_status"]


def test_history_is_idempotent_and_late_source_does_not_replace_current(db):
    later = START + timedelta(days=1)
    newest = record(CVE, later, Claim(CVE, "title", "Current synthetic title", "/title"))
    stale = record(CVE, START, Claim(CVE, "title", "Earlier synthetic title", "/title"))
    with db.begin() as connection:
        first = ingest_batch(connection, "cve_program", SourceBatch((newest,)), expected_cursor_version=0)
        repeat = ingest_batch(connection, "cve_program", SourceBatch((newest,)), expected_cursor_version=1)
        late = ingest_batch(connection, "cve_program", SourceBatch((stale,)), expected_cursor_version=2)
        assert (first["revisions"], repeat["revisions"], late["revisions"]) == (1, 0, 0)
        assert connection.scalar(select(func.count()).select_from(source_snapshots)) == 2
        assert connection.scalar(select(func.count()).select_from(intelligence_claims)) == 2
        with pytest.raises(IngestConflict):
            ingest_batch(connection, "cve_program", SourceBatch(()), expected_cursor_version=0)
    assert current(db)["title"] == "Current synthetic title"


def test_two_versions_of_one_cve_in_an_incremental_batch_keep_both_snapshots(db):
    older = record(CVE, START, Claim(CVE, "title", "Earlier fixture", "/title"))
    newer = record(CVE, START + timedelta(hours=1), Claim(CVE, "title", "Later fixture", "/title"))
    with db.begin() as connection:
        ingest_batch(connection, "cve_program", SourceBatch((newer, older), complete=True))
        assert connection.scalar(select(func.count()).select_from(source_snapshots)) == 2
    assert current(db)["title"] == "Later fixture"


def test_range_conflict_and_withdrawal_preserve_source_history(db):
    later = START + timedelta(days=1)
    cna = record(
        CVE, START, Claim(CVE, "title", "Synthetic CNA title", "/title"),
        Claim(CVE, "affected_range", {"ecosystem": "Composer", "package": "Example/App", "raw_range": "<2.0"}, "/range"),
    )
    ghsa = record(
        "GHSA-fixture", START, Claim(CVE, "title", "Synthetic GHSA title", "/title"),
        Claim(CVE, "affected_range", {"ecosystem": "composer", "package": "example/app", "raw_range": "<1.9"}, "/range"),
    )
    with db.begin() as connection:
        ingest_batch(connection, "cve_program", SourceBatch((cna,)))
        ingest_batch(connection, "github_advisory", SourceBatch((ghsa,)))
    conflicted = current(db)
    assert conflicted["title"] == "Synthetic CNA title"
    assert "title" in conflicted["projection"]["conflicts"]
    assert {item["status"] for item in conflicted["projection"]["affected_ranges"]} == {"disputed"}

    withdrawal = record("GHSA-fixture", later, Claim(CVE, "record_status", "withdrawn", "/withdrawn_at"))
    with db.begin() as connection:
        ingest_batch(connection, "github_advisory", SourceBatch((withdrawal,)))
        result = ingest_batch(connection, "github_advisory", SourceBatch((withdrawal,)))
        assert result["revisions"] == 0
        assert set(connection.execute(select(affected_ranges.c.status)).scalars()) == {"asserted", "retracted"}
    assert "title" not in current(db)["projection"]["conflicts"]


def test_full_catalog_reconciles_removed_entries_without_accepting_late_coverage(db):
    later = START + timedelta(days=1)
    with db.begin() as connection:
        ingest_batch(connection, "cve_program", SourceBatch((record(
            CVE, START, Claim(CVE, "title", "Synthetic title", "/title")
        ),)))
    assert current(db)["kev_status"] == "unknown"

    catalog = record("__catalog__", START)
    item = record(CVE, START, Claim(CVE, "kev_status", "listed", "/vulnerabilities/0"))
    full = SourceBatch((catalog, item), complete=True)
    with db.begin() as connection:
        ingest_batch(connection, "cisa_kev", full)
    assert current(db)["kev_status"] == "listed"

    new = SourceBatch((record("__catalog__", later),), complete=True)
    with db.begin() as connection:
        ingest_batch(connection, "cisa_kev", new)
        assert ingest_batch(connection, "cisa_kev", full)["stale"] == 1
    revised = current(db)
    assert revised["kev_status"] == "absent"
    assert revised["projection"]["coverage"]["kev_snapshot_id"]


def test_adapter_batches_preserve_curated_evidence_and_disclosure_status(db):
    locator = "/containers/cna/references"
    advisory = AdvisoryRecord(
        external_key=CVE, canonical_url="https://www.cve.org/CVERecord?id=" + CVE,
        upstream_version_key=START.isoformat(), upstream_updated_at=START, cve_ids=(CVE,),
        raw_body=json.dumps({"title": "Synthetic title", "disclosure_status": "reported", "disclosure_locator": locator,
                             "meta": {"state": "published"}}).encode(),
        title="Synthetic title", lifecycle_status="published", disclosure_status="reported", disclosure_locator=locator,
        cvss=(CvssObservation(9.4, "3.1", "CVSS:3.1/AV:N", "/upstream/v"),),
        ranges=(RangeObservation("maven", "example:lib", "[1.0,2.0)", "/upstream/r"),),
        upstream_sha256="f" * 64,
    )
    with db.begin() as connection:
        ingest_batch(connection, "cve_program", AdapterBatch((advisory,), {}, True, {"mode": "synthetic"}))
        assert connection.scalar(select(data_sources.c.coverage).where(
            data_sources.c.key == "cve_program"
        )) == {"mode": "synthetic"}
        snapshot = connection.execute(select(source_snapshots).join(
            source_records, source_records.c.current_snapshot_id == source_snapshots.c.id,
        )).mappings().one()
        assert json.loads(decompress(snapshot["compressed_body"]))["title"] == "Synthetic title"
        assert snapshot["response_meta"]["upstream_sha256"] == "f" * 64
        disclosure = connection.execute(select(artifact_revisions.c.disclosure_status).join(
            public_artifacts, public_artifacts.c.current_revision_id == artifact_revisions.c.id,
        )).scalar_one()
        assert disclosure == "reported"
        observations = disclosure_by_cve(connection, [CVE])[CVE]
        assert observations == [{
            "kind": "unknown", "status": "reported", "source_key": "cve_program",
            "source_url": advisory.canonical_url, "snapshot_id": snapshot["id"], "evidence_location": "cna_references",
        }]
        assert set(connection.scalars(select(intelligence_claims.c.evidence_locator).where(
            intelligence_claims.c.field.in_(("public_disclosure", "public_disclosure_link")),
        ))) == {locator}
        review_counts = select(disclosure_snapshot_reviews.c.evidence_count)
        assert connection.scalars(review_counts).all() == [1]
        duplicate = ingest_batch(connection, "cve_program", AdapterBatch((advisory,), {}, True, {}))
        assert duplicate["revisions"] == 0
        assert connection.scalars(review_counts).all() == [1]
    assert current(db)["severity"] == "critical"
    assert current(db)["projection"]["affected_ranges"][0]["parse_status"] == "parsed"
    with db.begin() as connection:
        later = record(CVE, START + timedelta(days=1), Claim(CVE, "title", "Title after correction", "/title"))
        ingest_batch(connection, "cve_program", SourceBatch((later,)))
        assert disclosure_by_cve(connection, [CVE])[CVE] == []
        assert sorted(connection.scalars(review_counts)) == [0, 1]


def test_disclosure_links_only_resolve_known_advisory_records():
    assert advisory_url("cve_program", CVE) == "https://www.cve.org/CVERecord?id=" + CVE
    key = "GHSA-cfgh-jmpq-rvwx"
    assert advisory_url("github_advisory", key) == f"https://github.com/advisories/{key}"
    assert advisory_url("cisa_kev", CVE) is None
    assert advisory_url("cve_program", CVE + "&url=https://example.invalid") is None



def test_component_and_range_normalization_preserves_ambiguity():
    assert normalize_component("Composer", " Example/Demo ") == (
        "composer", "example", "demo", "pkg:composer/example/demo",
    )
    assert normalize_component("Maven", "Example:Demo") == (
        "maven", "Example", "Demo", "pkg:maven/Example/Demo",
    )
    assert normalize_component("maven", "ambiguous") is None
    assert normalize_range("maven", "(,2.0]") == {"constraints": [{"operator": "<=", "version": "2.0"}]}
    assert normalize_range("maven", "[,2.0]") is None
    assert normalize_range("maven", "1.2") is None
    assert normalize_range("composer", "^1.0 || ~2.0") is None
