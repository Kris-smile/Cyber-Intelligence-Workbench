"""Rolling local observation brief, deduplicated by explicitly documented vulnerability identity."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Date, and_, case, cast, func, literal, or_, select, true, union_all

from ciw.ai_schema import ai_reviews, ai_runs
from ciw.schema import audit_events
from ciw.china_api import include_evidence
from ciw.china_schema import china_advisory_snapshots
from ciw.config import engine
from ciw.impact import impact_dimensions
from ciw.disclosure import attach_disclosure
from ciw.intel_api import expensive, known_score, rows, watched_match
from ciw.research_export import public_url
from ciw.intel_schema import (
    affected_ranges, components, data_sources, intelligence_claims, source_records, source_snapshots,
    vulnerabilities, vulnerability_artifacts, vulnerability_revisions,
)

router = APIRouter(prefix="/api/v1", tags=["research-digest"], dependencies=[Depends(expensive)])

snap, record, source = source_snapshots.c, source_records.c, data_sources.c
claim, vuln, china = intelligence_claims.c, vulnerabilities.c, china_advisory_snapshots.c
official = source_snapshots.join(source_records, record.current_snapshot_id == snap.id).join(data_sources)
chinese = official.join(china_advisory_snapshots, china.snapshot_id == snap.id)
chinese_id = func.coalesce(china.cve_id, record.external_key)


def event_query(start, end):
    """Each event cites one current source snapshot or a human decision about that snapshot."""
    recent = and_(snap.fetched_at >= start, snap.fetched_at < end)
    # Link the normalized snapshot to a CVE even when it only makes a range or material claim.
    associations = (official.join(intelligence_claims, claim.snapshot_id == snap.id)
        .outerjoin(affected_ranges, affected_ranges.c.id == claim.affected_range_id)
        .outerjoin(vulnerability_artifacts, vulnerability_artifacts.c.id == claim.vulnerability_artifact_id)
        .join(vulnerabilities, vuln.id == func.coalesce(claim.vulnerability_id, affected_ranges.c.vulnerability_id,
                                                       vulnerability_artifacts.c.vulnerability_id)))
    # A full KEV export labels every member with the catalog release. That timestamp
    # cannot establish when a particular vulnerability was published or revised.
    upstream = case((source.key != "cisa_kev", snap.upstream_updated_at)).label("upstream_updated_at")
    bulletin_day = case((china.cve_id.is_(None), china.published_at))

    def event(identifier, when, kind, native_date=cast(None, Date)):
        return select(identifier.label("identifier"), when.label("observed_at"), kind.label("kind"),
                      source.key.label("source_key"), record.external_key.label("external_key"),
                      snap.id.label("snapshot_id"), upstream, native_date.label("native_published"))

    regular = event(vuln.cve_id, snap.fetched_at, case(
        (record.first_seen_at == snap.fetched_at, "first_seen"), else_="advisory_update",
    )).select_from(associations).where(
        record.active, recent, source.key.in_(("nvd", "osv", "github_advisory", "cve_program", "cisa_kev")),
        # KEV catalog re-releases are not a new listing for every existing member.
        or_(source.key != "cisa_kev", record.first_seen_at == snap.fetched_at),
    ).distinct()
    bulletin = event(chinese_id, snap.fetched_at, case(
        (record.first_seen_at == snap.fetched_at, "first_seen"), else_="advisory_update",
    ), bulletin_day).select_from(chinese).where(record.active, recent)
    # Changing a decision is relevant even when its underlying bulletin is older.
    reviews = event(chinese_id, ai_reviews.c.created_at, literal("disclosure_review"), bulletin_day).select_from(
        official.outerjoin(china_advisory_snapshots, china.snapshot_id == snap.id)
        .join(ai_runs, ai_runs.c.snapshot_id == snap.id).join(ai_reviews, ai_reviews.c.ai_run_id == ai_runs.c.id),
    ).where(record.active, ai_runs.c.agent_key == "disclosure_suggestion",
            ai_reviews.c.created_at >= start, ai_reviews.c.created_at < end,
            or_(source.key == "cve_program", china.snapshot_id.is_not(None)))
    return union_all(regular, bulletin, reviews).cte("digest_events")


def disclosure_changes(conn, identifiers, start, end):
    """Compare each current bulletin in this page with the preceding accepted source version."""
    if not identifiers:
        return set()
    prior = source_snapshots.alias("prior")
    prior_accepted = select(1).where(audit_events.c.action == "advisory.imported",
        audit_events.c.object_id == prior.c.id, audit_events.c.safe_details["stale"].as_boolean().is_(False)).exists()
    earlier = select(prior.c.id).where(
        prior.c.record_id == snap.record_id, prior.c.id != snap.id, prior.c.fetched_at <= snap.fetched_at,
        or_(source.key.in_(("cve_program", "nvd", "github_advisory", "osv")), prior_accepted),
        or_(prior.c.upstream_updated_at.is_(None), prior.c.upstream_updated_at <= snap.upstream_updated_at),
    ).order_by(prior.c.upstream_updated_at.desc().nulls_last(), prior.c.fetched_at.desc(), prior.c.id).limit(1)
    # A GHSA or OSV advisory can describe multiple CVEs under its own native key.
    # Reuse the event association rather than inferring the CVE from that key.
    events = event_query(start, end)
    pairs = conn.execute(select(events.c.identifier, snap.id,
        earlier.correlate(source_snapshots, data_sources).scalar_subquery()).distinct()
        .select_from(official.join(events, events.c.snapshot_id == snap.id))
        .where(snap.fetched_at >= start, snap.fetched_at < end, events.c.identifier.in_(identifiers),
               source.key.in_(("cve_program", "nvd", "github_advisory", "osv", "cnvd", "cnnvd")))).all()
    snapshot_ids = {sid for _, current, previous in pairs for sid in (current, previous) if sid}
    if not snapshot_ids:
        return set()
    states = {sid: set() for sid in snapshot_ids}
    for sid, values in conn.execute(select(china.snapshot_id, china.disclosures).where(china.snapshot_id.in_(snapshot_ids))):
        states[sid].update((value["kind"], value["status"], tuple(value.get("reference_platforms", []))) for value in values)
    for sid, value in conn.execute(select(claim.snapshot_id, claim.value).where(claim.snapshot_id.in_(snapshot_ids),
            claim.field == "public_disclosure_link", claim.action != "retract")):
        states[sid].add((value["kind"], value["status"], tuple(value.get("reference_platforms", []))))
    return {identifier for identifier, current, previous in pairs if states[current] != states.get(previous, set())}



def attach_components(conn, entries):
    by_cve = {item["cve_id"]: item for item in entries if item["cve_id"]}
    if not by_cve:
        return
    ar, component = affected_ranges.c, components.c
    query = select(vuln.cve_id, component.ecosystem, component.namespace, component.name, ar.raw_range, ar.status,
        func.row_number().over(partition_by=vuln.id, order_by=(
            component.ecosystem, component.namespace, component.name, ar.raw_range, ar.id,
        )).label("position")).select_from(affected_ranges.join(components).join(vulnerabilities)).where(
            vuln.cve_id.in_(by_cve), ar.status.in_(("asserted", "disputed")),
        ).subquery()
    for value in rows(conn, select(query).where(query.c.position <= 6).order_by(query.c.cve_id, query.c.position)):
        entry = by_cve[value.pop("cve_id")]
        if value.pop("position") <= 5:
            entry["components"].append(value)
        else:
            entry["more_components"] = True


def digest(conn, hours, page_number, page_size, end, *, recent_only=False, published_only=False):
    start = end - timedelta(hours=hours)
    events = event_query(start, end)
    if recent_only:
        events = select(events).where(events.c.upstream_updated_at >= start,
                                      events.c.upstream_updated_at < end).cte("recent_source_events")
    grouped = select(
        events.c.identifier, func.array_agg(func.distinct(events.c.kind)).label("changes"),
        func.max(events.c.observed_at).label("observed_at"),
        func.max(events.c.native_published).label("bulletin_day"),
        func.coalesce(func.bool_or(events.c.upstream_updated_at.between(start, end)), False).label("recent_upstream"),
    ).group_by(events.c.identifier).cte("digest_groups")
    rev = vulnerability_revisions.c
    candidates = grouped.outerjoin(vulnerabilities, vuln.cve_id == grouped.c.identifier).outerjoin(
        vulnerability_revisions, rev.id == vuln.current_revision_id)
    publication_conflict = rev.projection["conflicts"]["published_at"].astext.is_not(None)
    rank = select(grouped, rev.published_at.label("cve_published"), publication_conflict.label("publication_conflicted"),
        watched_match.label("watched_component"),
        func.coalesce(rev.kev_status == "listed", False).label("kev_listed"),
        func.coalesce(known_score & (rev.cvss_score >= 7), False).label("high_risk"),
    ).select_from(candidates)
    if published_only:
        # A date-only bulletin can pass a rolling window only if the entire
        # source-local calendar day is inside it. Keep its original date precision.
        zone = ZoneInfo("Asia/Shanghai")
        local_start, local_end = start.astimezone(zone), end.astimezone(zone)
        first_whole_day = local_start.date()
        if local_start != local_start.replace(hour=0, minute=0, second=0, microsecond=0):
            first_whole_day += timedelta(days=1)
        rank = rank.where(or_(
            and_(~publication_conflict, rev.published_at >= start, rev.published_at < end),
            and_(vuln.id.is_(None), grouped.c.bulletin_day >= first_whole_day,
                 grouped.c.bulletin_day < local_end.date()),
        ))
    rank = rank.cte("digest_rank")
    total = conn.scalar(select(func.count()).select_from(rank))
    total_pages = (total + page_size - 1) // page_size
    page_number = min(page_number, max(total_pages, 1))
    def ordering(table):
        return (table.c.watched_component.desc(), table.c.recent_upstream.desc().nulls_last(),
                table.c.kev_listed.desc(), table.c.high_risk.desc(), table.c.observed_at.desc(), table.c.identifier)
    window = select(rank).order_by(*ordering(rank)).offset((page_number - 1) * page_size).limit(
        page_size).cte("digest_page")
    latest = select(events).where(events.c.identifier == window.c.identifier).order_by(
        events.c.observed_at.desc(), events.c.source_key, events.c.external_key, events.c.snapshot_id,
    ).limit(1).lateral()
    query = select(window, latest.c.source_key, latest.c.external_key, latest.c.snapshot_id, latest.c.upstream_updated_at,
        vuln.cve_id.label("catalog_cve"), rev.title, rev.severity, rev.cvss_score, rev.cvss_vector, rev.kev_status,
        rev.projection["conflicts"]["cvss"].astext.is_not(None).label("score_conflicted"),
        china.title.label("bulletin_title"), china.disclosures, china.cve_id.label("mapped_cve"),
        snap.response_meta["canonical_url"].astext.label("canonical_url"),
    ).select_from(window.join(latest, true())
        .join(source_snapshots, snap.id == latest.c.snapshot_id)
        .outerjoin(vulnerabilities, vuln.cve_id == window.c.identifier)
        .outerjoin(vulnerability_revisions, rev.id == vuln.current_revision_id)
        .outerjoin(china_advisory_snapshots, china.snapshot_id == latest.c.snapshot_id)
    ).order_by(*ordering(window))
    items = rows(conn, query)
    catalog, native = [], []
    for item in items:
        cve = item.pop("catalog_cve")
        mapped = item.pop("mapped_cve")
        item["cve_id"] = cve or mapped
        cve_date, bulletin_day = item.pop("cve_published"), item.pop("bulletin_day")
        publication = (None if item["publication_conflicted"] else cve_date) if cve else bulletin_day
        if isinstance(publication, datetime):
            publication = publication.astimezone(UTC)
        item["published_at"] = publication.isoformat() if publication is not None else None
        item["publication_precision"] = ("datetime" if cve else "date") if publication is not None else None
        item["publication_origin"] = ("cve_projection" if cve else "china_advisory") if publication is not None else None
        item["title"] = item["title"] or item["bulletin_title"]
        item.pop("bulletin_title")
        item["kev_status"] = item["kev_status"] or "unknown"
        item["components"] = []
        item["more_components"] = False
        if cve or mapped:
            # A Chinese bulletin can name a CVE not present in the international catalog.
            item["detail_path"] = "#/vulnerabilities/" + (cve if cve else "china/" + item["external_key"])
            catalog.append(item)
        else:
            item["detail_path"] = "#/vulnerabilities/china/" + item["external_key"]
            native.append(item)
    attach_disclosure(conn, catalog)
    include_evidence(conn, native, international=False)
    attach_components(conn, items)
    changed = disclosure_changes(conn, [item["identifier"] for item in items], start, end)
    for item in items:
        if item["identifier"] in changed:
            item["changes"].append("disclosure_change")
        item["impact_summary"] = impact_dimensions(item.pop("cvss_vector"))
        item["observations"] = item.pop("disclosure_evidence")
        item.pop("disclosures", None)
        item["source_url"] = public_url(item["source_key"], item["external_key"], item["identifier"],
                                        item.pop("canonical_url"))
    return {"published_only": published_only, "recent_only": recent_only, "hours": hours, "window_start": start, "window_end": end, "total": total,
            "page": page_number, "page_size": page_size, "total_pages": total_pages, "items": items}


@router.get("/research-digest")
def research_digest(hours: Literal["48", "72"] = "48", recent_only: bool = False, published_only: bool = False,
                    page: Annotated[int, Query(ge=1, le=1000000)] = 1,
                    page_size: Annotated[int, Query(ge=1, le=50)] = 15):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        return {"data": digest(conn, int(hours), page, page_size, datetime.now(UTC),
                               recent_only=recent_only, published_only=published_only)}
