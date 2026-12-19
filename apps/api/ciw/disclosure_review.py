"""Review stored disclosure metadata in the ingestion transaction or bounded local batches."""

import argparse
import json

from sqlalchemy import and_, case, exists, func, select
from sqlalchemy.dialects.postgresql import insert

from ciw.china_schema import china_advisory_snapshots
from ciw.config import engine
from ciw.intel_schema import (
    data_sources, disclosure_snapshot_reviews, intelligence_claims, source_records, source_snapshots,
)


REVIEW_VERSION = 1
BULLETIN_SOURCES = ("cnvd", "cnnvd")
REVIEW_SOURCES = ("cve_program", "nvd", "github_advisory", "osv", *BULLETIN_SOURCES)
MAX_BATCH_SIZE = 1000


def _write_reviews(connection, snapshot_ids, source_key):
    if source_key not in REVIEW_SOURCES or not snapshot_ids:
        return 0
    if source_key not in BULLETIN_SOURCES:
        claims = intelligence_claims.c
        # Only count the link claim. Its paired artifact claim records the same observation.
        evidence_count = select(func.count()).where(
            claims.snapshot_id == source_snapshots.c.id,
            claims.field == "public_disclosure_link",
            claims.action != "retract",
        ).scalar_subquery()
    else:
        evidence_count = select(func.jsonb_array_length(china_advisory_snapshots.c.disclosures)).where(
            china_advisory_snapshots.c.snapshot_id == source_snapshots.c.id,
        ).scalar_subquery()

    snapshots = source_snapshots.join(source_records, source_records.c.id == source_snapshots.c.record_id).join(
        data_sources, data_sources.c.id == source_records.c.source_id,
    )
    rows = select(source_snapshots.c.id, REVIEW_VERSION, evidence_count, func.now()).select_from(snapshots).where(
        data_sources.c.key == source_key, source_snapshots.c.id.in_(snapshot_ids),
    ).order_by(source_snapshots.c.id)
    table = disclosure_snapshot_reviews
    statement = insert(table).from_select(("snapshot_id", "review_version", "evidence_count", "reviewed_at"), rows)
    statement = statement.on_conflict_do_update(
        index_elements=[table.c.snapshot_id],
        set_={key: statement.excluded[key] for key in ("review_version", "evidence_count", "reviewed_at")},
        where=table.c.review_version < statement.excluded.review_version,
    ).returning(table.c.snapshot_id)
    return len(connection.execute(statement).all())


def review_snapshot(connection, snapshot_id, source_key):
    """Review an immutable snapshot once, after its evidence has been saved."""
    return _write_reviews(connection, [snapshot_id], source_key)


def review_is_current(version):
    return version >= REVIEW_VERSION


def review_snapshot_query(status, source_key):
    r, s, record, src = disclosure_snapshot_reviews.c, source_snapshots.c, source_records.c, data_sources.c
    current = review_is_current(r.review_version)
    classification = case((current & (r.evidence_count > 0), "with_evidence"),
                          (current, "without_evidence"), else_="pending")
    joins = (source_snapshots.join(source_records, record.id == s.record_id)
             .join(data_sources, src.id == record.source_id)
             .outerjoin(disclosure_snapshot_reviews, r.snapshot_id == s.id))
    query = select(s.id.label("snapshot_id"), src.key.label("source_key"), record.external_key, s.fetched_at,
                   func.coalesce(record.active & (record.current_snapshot_id == s.id), False).label("is_current"),
                   classification.label("status"), r.review_version, r.reviewed_at.label("checked_at"),
                   case((current, r.evidence_count)).label("evidence_count")).select_from(joins).where(
                       src.key.in_(REVIEW_SOURCES))
    if source_key:
        query = query.where(src.key == source_key)
    if status != "all":
        query = query.where(classification == status)
    return query


def get_review_coverage(connection):
    """Return all-snapshot coverage for each supported source, including empty catalogues."""
    reviews = disclosure_snapshot_reviews.c
    joins = data_sources.outerjoin(source_records, source_records.c.source_id == data_sources.c.id).outerjoin(
        source_snapshots, source_snapshots.c.record_id == source_records.c.id,
    ).outerjoin(disclosure_snapshot_reviews, and_(
        reviews.snapshot_id == source_snapshots.c.id, review_is_current(reviews.review_version),
    ))
    results = {
        key: {"total_snapshots": 0, "reviewed_snapshots": 0, "with_evidence": 0,
              "last_reviewed_at": None, "review_version": REVIEW_VERSION}
        for key in REVIEW_SOURCES
    }
    query = select(
        data_sources.c.key, func.count(source_snapshots.c.id), func.count(reviews.snapshot_id),
        func.count(reviews.snapshot_id).filter(reviews.evidence_count > 0), func.max(reviews.reviewed_at),
    ).select_from(joins).where(data_sources.c.key.in_(REVIEW_SOURCES)).group_by(data_sources.c.key)
    for key, total, reviewed, with_evidence, last_reviewed in connection.execute(query):
        results[key].update(total_snapshots=total, reviewed_snapshots=reviewed,
                            with_evidence=with_evidence, last_reviewed_at=last_reviewed)
    return results


def backfill_batch(connection, batch_size=100, source_key=None):
    """Return selected and written counts. The caller commits each batch independently."""
    if not 1 <= batch_size <= MAX_BATCH_SIZE:
        raise ValueError(f"batch size must be between 1 and {MAX_BATCH_SIZE}")
    if source_key is not None and source_key not in REVIEW_SOURCES:
        raise ValueError("unsupported disclosure review source")
    reviews = disclosure_snapshot_reviews.c
    snapshots = source_snapshots.join(source_records, source_records.c.id == source_snapshots.c.record_id).join(
        data_sources, data_sources.c.id == source_records.c.source_id,
    )
    query = select(source_snapshots.c.id, data_sources.c.key).select_from(snapshots).where(
        data_sources.c.key.in_([source_key] if source_key else REVIEW_SOURCES),
        ~exists().where(reviews.snapshot_id == source_snapshots.c.id, review_is_current(reviews.review_version)),
    ).order_by(source_snapshots.c.id).limit(batch_size)
    by_source = {key: [] for key in REVIEW_SOURCES}
    for snapshot_id, key in connection.execute(query):
        by_source[key].append(snapshot_id)
    selected = sum(len(ids) for ids in by_source.values())
    written = sum(_write_reviews(connection, ids, key) for key, ids in by_source.items())
    return selected, written


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--max-batches", type=int)
    parser.add_argument("--source", choices=REVIEW_SOURCES)
    parser.add_argument("--coverage-only", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.batch_size <= MAX_BATCH_SIZE or (args.max_batches is not None and args.max_batches < 1):
        parser.error(f"expected batch size 1..{MAX_BATCH_SIZE} and a positive batch limit")
    db = engine()
    batches = written = 0
    while not args.coverage_only and (args.max_batches is None or batches < args.max_batches):
        with db.begin() as connection:
            selected, count = backfill_batch(connection, args.batch_size, args.source)
        written += count
        if not selected:
            break
        batches += 1
    with db.connect() as connection:
        coverage = get_review_coverage(connection)
    print(json.dumps({"batches": batches, "reviewed": written, "coverage": coverage},
                     default=lambda timestamp: timestamp.isoformat()))


if __name__ == "__main__":
    main()
