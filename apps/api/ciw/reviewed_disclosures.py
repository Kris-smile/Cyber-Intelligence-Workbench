"""Project human-reviewed disclosure suggestions alongside the cited advisory."""

from collections import defaultdict

from sqlalchemy import func, or_, select, true

from ciw.ai_schema import ai_reviews, ai_runs
from ciw.china_schema import china_advisory_snapshots
from ciw.intel_schema import data_sources, source_records, source_snapshots
from ciw.schema import jobs, users


def accepted_disclosure_reviews():
    """Select suggestions with a successful run and a currently accepted review."""
    runs, reviews = ai_runs.c, ai_reviews.c
    # The decision predicate belongs after LIMIT: a later rejection supersedes an acceptance.
    latest = select(reviews.id, reviews.reviewer_id, reviews.created_at, reviews.decision).where(
        reviews.ai_run_id == runs.id,
    ).order_by(reviews.created_at.desc(), reviews.id.desc()).limit(1).lateral()
    return select(
        runs.id.label("run_id"), runs.snapshot_id, runs.output, runs.inputs[0]["locator"].astext.label("location"),
        latest.c.id.label("review_id"), latest.c.created_at, users.c.login_key,
    ).select_from(ai_runs.join(jobs, jobs.c.id == runs.job_id)
                  .join(latest, true()).join(users, users.c.id == latest.c.reviewer_id)).where(
        runs.agent_key == "disclosure_suggestion", jobs.c.state == "succeeded",
        latest.c.decision == "accepted", runs.output["status"].astext.in_(("public", "reported", "withdrawn")),
    ).subquery()


def reviewed_observations(connection, *, cve_ids=(), snapshot_ids=(), cna_only=False):
    """Group by CVE for current projections or by snapshot for exact historical reads."""
    grouped = defaultdict(list)
    if not cve_ids and not snapshot_ids:
        return grouped
    accepted = accepted_disclosure_reviews()
    snaps, records, sources = source_snapshots.c, source_records.c, data_sources.c
    tables = (accepted.join(source_snapshots, snaps.id == accepted.c.snapshot_id)
              .join(source_records, records.id == snaps.record_id)
              .join(data_sources, sources.id == records.source_id))
    if snapshot_ids:
        group = snaps.id
        selected = snaps.id.in_(snapshot_ids)
    else:
        group = records.external_key
        match = (sources.key == "cve_program") & records.external_key.in_(cve_ids)
        if not cna_only:
            china = china_advisory_snapshots.c
            tables = tables.outerjoin(china_advisory_snapshots, china.snapshot_id == snaps.id)
            match = or_(match, china.cve_id.in_(cve_ids))
            group = func.coalesce(china.cve_id, records.external_key)
        selected = records.active & (records.current_snapshot_id == snaps.id) & match
    query = select(
        group.label("group_key"), accepted, sources.key.label("source_key"),
        snaps.response_meta["canonical_url"].astext.label("source_url"), snaps.fetched_at, snaps.upstream_updated_at,
    ).select_from(tables).where(selected).order_by(accepted.c.created_at.desc(), accepted.c.review_id.desc())
    for row in connection.execute(query):
        grouped[row.group_key].append({
            "attribution": "analyst_review", "kind": row.output["kind"], "status": row.output["status"],
            "evidence_location": row.location, "source_key": row.source_key, "source_url": row.source_url,
            "snapshot_id": row.snapshot_id, "run_id": row.run_id, "review_id": row.review_id,
            "reviewed_by": row.login_key, "checked_at": row.created_at,
            "fetched_at": row.fetched_at, "upstream_updated_at": row.upstream_updated_at,
        })
    return grouped
