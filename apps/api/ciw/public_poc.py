"""Current public PoC statements indexed by reporting snapshot and vulnerability."""
from collections import defaultdict

from sqlalchemy import case, exists, func, or_, select, union

from ciw.ai_schema import ai_reviews, ai_runs
from ciw.schema import jobs
from ciw.china_evidence import bulletin_observations
from ciw.china_schema import china_advisory_snapshots
from ciw.disclosure import advisory_url, claim_observation, linked_disclosures
from ciw.disclosure_review import BULLETIN_SOURCES
from ciw.intel_schema import (
    data_sources, disclosure_snapshot_reviews, source_records, source_snapshots, vulnerabilities, vulnerability_revisions,
)
from ciw.reviewed_disclosures import accepted_disclosure_reviews, reviewed_observations


def current_public_poc_sources():
    """One (CVE or NULL, current snapshot) pair per explicit public PoC statement."""
    snap, record, source = source_snapshots.c, source_records.c, data_sources.c
    china = china_advisory_snapshots.c
    linked = linked_disclosures().subquery()
    international = select(linked.c.cve_id, linked.c.snapshot_id, linked.c.cve_id.label("identifier")).where(
        linked.c.value.contains({"kind": "poc", "status": "public"}),
    )
    current = source_records.join(source_snapshots, record.current_snapshot_id == snap.id).join(
        data_sources, source.id == record.source_id)
    bulletin = select(china.cve_id, china.snapshot_id, func.coalesce(china.cve_id, record.external_key)).select_from(
        current.join(china_advisory_snapshots, china.snapshot_id == snap.id)
    ).where(record.active, china.disclosures.contains([{"kind": "poc", "status": "public"}]))
    accepted = accepted_disclosure_reviews()
    reviewed_cve = case((source.key == "cve_program", record.external_key), else_=china.cve_id)
    decisions = select(reviewed_cve, snap.id, func.coalesce(reviewed_cve, record.external_key)).select_from(
        current.join(accepted, accepted.c.snapshot_id == snap.id)
        .outerjoin(china_advisory_snapshots, china.snapshot_id == snap.id)
    ).where(record.active, or_(source.key == "cve_program", china.snapshot_id.is_not(None)),
            accepted.c.output.contains({"kind": "poc", "status": "public"}))
    return union(international, bulletin, decisions).subquery("public_poc_sources")


def report_identifiers(connection, identifiers):
    """Return the eligible explicit CVE mappings and unmapped native IDs in one read."""
    if not identifiers:
        return set()
    pairs = current_public_poc_sources().c
    return set(connection.scalars(select(pairs.identifier).distinct().where(pairs.identifier.in_(identifiers))))


def attach_report_status(connection, entry):
    identifier = entry["cve_id"] or entry["native_id"]
    available = bool(report_identifiers(connection, [identifier]))
    entry["research_report_available"] = available
    entry["pending_report_review"] = None
    if available:
        return
    # Pending suggestions can explain an unavailable report but never qualify it.
    snap, rec, src = source_snapshots.c, source_records.c, data_sources.c
    china, run = china_advisory_snapshots.c, ai_runs.c
    current_runs = (source_records.join(data_sources, src.id == rec.source_id)
                    .join(source_snapshots, snap.id == rec.current_snapshot_id)
                    .join(ai_runs, run.snapshot_id == snap.id).join(jobs, jobs.c.id == run.job_id)
                    .outerjoin(china_advisory_snapshots, china.snapshot_id == snap.id))
    if entry["cve_id"]:
        related = or_((src.key == "cve_program") & (rec.external_key == identifier), china.cve_id == identifier)
    else:
        related = snap.id == entry["snapshot_id"]
    query = select(run.id.label("run_id"), snap.id.label("snapshot_id")).select_from(current_runs).where(
        rec.active, related, run.agent_key == "disclosure_suggestion", jobs.c.state == "succeeded",
        run.output.contains({"kind": "poc", "status": "public"}),
        ~exists(select(1).where(ai_reviews.c.ai_run_id == run.id)),
    ).order_by(run.created_at.desc(), run.id.desc()).limit(1)
    pending = connection.execute(query).mappings().first()
    if pending:
        entry["pending_report_review"] = dict(pending)


def catalog_query(term):
    pairs = current_public_poc_sources()
    snap, record, source = source_snapshots.c, source_records.c, data_sources.c
    china, vuln, rev = china_advisory_snapshots.c, vulnerabilities.c, vulnerability_revisions.c
    checks = disclosure_snapshot_reviews.c
    title = func.coalesce(china.title, rev.title)
    query = select(
        pairs.c.cve_id, pairs.c.snapshot_id, vuln.cve_id.label("catalog_cve"), title.label("title"),
        source.key.label("source_key"), record.external_key, china.disclosures,
        func.coalesce(snap.response_meta["canonical_url"].astext, record.canonical_url).label("canonical_url"),
        snap.fetched_at, checks.reviewed_at.label("checked_at"),
    ).select_from(
        pairs.join(source_snapshots, snap.id == pairs.c.snapshot_id).join(source_records, record.id == snap.record_id)
        .join(data_sources, source.id == record.source_id)
        .outerjoin(china_advisory_snapshots, china.snapshot_id == snap.id)
        .outerjoin(vulnerabilities, vuln.cve_id == pairs.c.cve_id)
        .outerjoin(vulnerability_revisions, rev.id == vuln.current_revision_id)
        .outerjoin(disclosure_snapshot_reviews, checks.snapshot_id == snap.id)
    )
    if term:
        query = query.where(or_(*(col.icontains(term, autoescape=True) for col in (
            pairs.c.cve_id, record.external_key, title, source.key))))
    return query


def attach_catalog_observations(connection, items):
    if not items:
        return
    ids = {item["snapshot_id"] for item in items}
    accepted = reviewed_observations(connection, snapshot_ids=ids)
    linked = linked_disclosures().subquery()
    statements = defaultdict(list)
    for row in connection.execute(select(linked).where(linked.c.snapshot_id.in_(ids)).order_by(
            linked.c.cve_id, linked.c.value["kind"].astext, linked.c.value["status"].astext)):
        statements[row.cve_id, row.snapshot_id].append(claim_observation(row.value, row.evidence_locator, row.key))
    for item in items:
        source, key, snapshot = item["source_key"], item["external_key"], item["snapshot_id"]
        is_bulletin = source in BULLETIN_SOURCES
        url = item.pop("canonical_url")
        item["source_url"] = url if is_bulletin else advisory_url(source, key)
        item["native_id"] = key if is_bulletin else None
        disclosures = item.pop("disclosures")
        evidence = bulletin_observations(disclosures) if is_bulletin else statements[item["cve_id"], snapshot]
        decisions = accepted[snapshot]
        item["observations"] = [*evidence, *decisions]
        check_times = [obs["checked_at"] for obs in decisions]
        if item["checked_at"]:
            check_times.append(item["checked_at"])
        item["checked_at"] = max(check_times, default=None)
