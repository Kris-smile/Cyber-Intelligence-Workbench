"""Current public PoC statements indexed by reporting snapshot and vulnerability."""
from collections import defaultdict

from sqlalchemy import Text, case, exists, func, or_, select, union
from sqlalchemy.dialects.postgresql import array

from ciw.ai_schema import ai_reviews, ai_runs
from ciw.china_evidence import bulletin_observations
from ciw.china_schema import china_advisory_snapshots
from ciw.disclosure import advisory_snapshot_pairs, advisory_url, claim_observation, linked_disclosures
from ciw.disclosure_review import BULLETIN_SOURCES, REVIEW_SOURCES
from ciw.intel_store import PARSER_VERSION
from ciw.intel_schema import (
    data_sources, disclosure_snapshot_reviews, intelligence_claims, source_records, source_snapshots, vulnerabilities, vulnerability_revisions,
)
from ciw.reviewed_disclosures import accepted_disclosure_reviews, reviewed_observations
from ciw.schema import jobs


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


def source_rows_query(pairs):
    snap, record, source = source_snapshots.c, source_records.c, data_sources.c
    china, vuln, rev = china_advisory_snapshots.c, vulnerabilities.c, vulnerability_revisions.c
    checks = disclosure_snapshot_reviews.c
    title = func.coalesce(china.title, rev.title)
    return select(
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


def catalog_query(term):
    query = source_rows_query(current_public_poc_sources())
    fields = query.selected_columns
    if term:
        query = query.where(or_(*(col.icontains(term, autoescape=True) for col in (
            fields.cve_id, fields.external_key, fields.title, fields.source_key))))
    return query


def grouped_sources(identifiers):
    pairs = advisory_snapshot_pairs(identifiers)
    query = source_rows_query(pairs).where(source_records.c.active,
        source_records.c.current_snapshot_id == pairs.c.snapshot_id, data_sources.c.key.in_(REVIEW_SOURCES))
    # Use the title of this advisory for a title search, even if a different source supplies the CVE title.
    claim = intelligence_claims.c
    # An empty PostgreSQL text path extracts the root JSON string without quotes.
    title_value = claim.value.op("#>>", return_type=Text)(array([], type_=Text))
    local_title = select(title_value).where(claim.snapshot_id == pairs.c.snapshot_id,
        claim.vulnerability_id == vulnerabilities.c.id, claim.field == "title",
        claim.parser_version == PARSER_VERSION, claim.action != "retract"
    ).order_by(claim.claim_key).limit(1).correlate(pairs, vulnerabilities)
    identifier = func.coalesce(pairs.c.cve_id, source_records.c.external_key)
    return query.add_columns(identifier.label("identifier"), vulnerability_revisions.c.title.label("catalog_title"),
        func.coalesce(china_advisory_snapshots.c.title, local_title.scalar_subquery()).label("source_title"))


def vulnerability_catalog_query(term):
    eligible = current_public_poc_sources()
    counts = select(eligible.c.identifier, func.count().label("public_source_count")).group_by(
        eligible.c.identifier).cte("eligible_counts")
    sources = grouped_sources(select(counts.c.identifier)).subquery()
    accepted = accepted_disclosure_reviews()
    review_times = select(accepted.c.snapshot_id, func.max(accepted.c.created_at).label("latest")).group_by(
        accepted.c.snapshot_id).subquery()
    src = sources.c
    checked_at = func.max(func.greatest(src.checked_at, review_times.c.latest))
    # Prefer the CVE catalog title; without a catalog revision use a stable bulletin title.
    title = func.coalesce(func.max(src.catalog_title), func.min(src.source_title))
    query = select(src.identifier, func.max(src.cve_id).label("cve_id"), func.max(src.catalog_cve).label("catalog_cve"),
        func.min(src.external_key).filter(src.source_key.in_(BULLETIN_SOURCES)).label("native_id"),
        title.label("title"), counts.c.public_source_count, checked_at.label("checked_at")
    ).select_from(sources.join(counts, counts.c.identifier == src.identifier)
        .outerjoin(review_times, review_times.c.snapshot_id == src.snapshot_id)
    ).group_by(src.identifier, counts.c.public_source_count)
    if term:
        # Match any current source before paging while retaining counts for the whole group.
        searchable = (src.identifier, src.external_key, src.source_title, src.catalog_title, src.source_key)
        matches = or_(*(column.icontains(term, autoescape=True) for column in searchable))
        query = query.having(func.bool_or(matches))
    return select(query.subquery())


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
