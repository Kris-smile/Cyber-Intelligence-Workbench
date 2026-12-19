"""Authenticated views over independently catalogued Chinese advisory observations."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import or_, select

from ciw.china_evidence import bulletin_evidence
from ciw.china_import import ChinaSource
from ciw.china_schema import china_advisory_snapshots
from ciw.config import engine
from ciw.disclosure import attach_catalog_checks, attach_disclosure, attach_review_times, disclosure_by_cve
from ciw.disclosure_review import review_is_current
from ciw.intel_api import Cursor, Limit, PageNumber, Search, catalog_page, expensive, one, rows
from ciw.intel_schema import disclosure_snapshot_reviews, data_sources, source_records, source_snapshots
from ciw.public_poc import attach_report_status
from ciw.reviewed_disclosures import reviewed_observations

router = APIRouter(prefix="/api/v1/china", tags=["china-advisories"], dependencies=[Depends(expensive)])

record = source_records.c
snap = source_snapshots.c
fields = china_advisory_snapshots.c
native_id = record.external_key.label("native_id")
advisory_query = select(
    record.id, native_id, data_sources.c.key.label("source_key"),
    fields.title, fields.cve_id, fields.published_at, fields.disclosures, fields.snapshot_id,
    snap.response_meta["canonical_url"].astext.label("canonical_url"),
    snap.fetched_at, snap.fetched_at.label("updated_at"),
).select_from(
    source_records.join(data_sources, record.source_id == data_sources.c.id)
    .join(source_snapshots, snap.record_id == record.id)
    .join(china_advisory_snapshots, fields.snapshot_id == snap.id)
)
current_query = advisory_query.where(snap.id == record.current_snapshot_id, record.active)


def include_evidence(connection, entries, *, international):
    ids = {item["cve_id"] for item in entries if item["cve_id"]} if international else set()
    by_cve = disclosure_by_cve(connection, ids)
    checked = set(connection.scalars(select(disclosure_snapshot_reviews.c.snapshot_id).where(
        disclosure_snapshot_reviews.c.snapshot_id.in_([item["snapshot_id"] for item in entries]),
        review_is_current(disclosure_snapshot_reviews.c.review_version),
    ))) if entries else set()
    for entry in entries:
        entry["disclosure_check"] = {"total": 1, "reviewed": int(entry["snapshot_id"] in checked), "references_checked": 0}
        own = bulletin_evidence(entry.pop("disclosures"), entry["source_key"], entry["canonical_url"], entry["snapshot_id"])
        entry["disclosure_evidence"] = [*own, *by_cve.get(entry["cve_id"], [])]
    attach_review_times(connection, entries)
    own_reviews = reviewed_observations(connection, snapshot_ids={row["snapshot_id"] for row in entries})
    cna_reviews = reviewed_observations(connection, cve_ids=ids, cna_only=True)
    for entry in entries:
        entry["disclosure_evidence"].extend(own_reviews[entry["snapshot_id"]])
        entry["disclosure_evidence"].extend(cna_reviews[entry["cve_id"]])


def attach_report_evidence(connection, row):
    """Keep native history scoped to its bulletin and report evidence scoped to its explicit identity."""
    if row["cve_id"]:
        associated = {"cve_id": row["cve_id"]}
        attach_disclosure(connection, [associated])
        attach_catalog_checks(connection, [associated], with_source=True)
        row["report_evidence"] = associated["disclosure_evidence"]
        row["report_check"] = associated["disclosure_check"]
    else:
        row["report_evidence"] = row["disclosure_evidence"]
        row["report_check"] = {**row["disclosure_check"], "snapshot_id": row["snapshot_id"]}


@router.get("/advisories")
def advisories(q: Search = None, source: Annotated[ChinaSource | None, Query()] = None,
               cursor: Cursor = None, limit: Limit = 25, number: PageNumber = None):
    query = current_query
    if source:
        query = query.where(data_sources.c.key == source)
    if q:
        query = query.where(or_(
            record.external_key.icontains(q, autoescape=True),
            fields.cve_id.icontains(q, autoescape=True),
            fields.title.icontains(q, autoescape=True),
        ))
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        result = catalog_page(connection, query, native_id, cursor, limit, ["china_advisories", q, source], number)
        include_evidence(connection, result["data"], international=True)
        return result


@router.get("/advisories/{native_id}")
def advisory(native_id: Annotated[str, Path(min_length=1, max_length=32)]):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        row = one(connection, current_query.where(record.external_key == native_id.upper()), "advisory_not_found")
        include_evidence(connection, [row], international=True)
        attach_report_status(connection, row)
        attach_report_evidence(connection, row)
        history = rows(connection, advisory_query.where(record.id == row["id"])
                       .order_by(snap.fetched_at.desc(), snap.id.desc()).limit(25))
        include_evidence(connection, history, international=False)
        row["history"] = history
    return {"data": row}
