"""Authenticated workspace overview over one consistent PostgreSQL snapshot."""

from datetime import UTC, date, datetime, time, timedelta
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import exists, func, or_, select, union_all

from ciw.ai_schema import ai_reviews, ai_runs
from ciw.china_schema import china_advisory_snapshots
from ciw.config import engine
from ciw.disclosure import attach_disclosure
from ciw.disclosure_review import REVIEW_SOURCES
from ciw.intel_jobs import source_rows
from ciw.intel_api import (
    expensive, known_score, priority, rows, vulnerability_query, watched_match,
)
from ciw.intel_schema import (
    component_watches, data_sources, disclosure_snapshot_reviews, intelligence_claims,
    source_records, source_snapshots, vulnerabilities, vulnerability_revisions,
)
from ciw.report_schema import reports
from ciw.research_schema import research_tasks
from ciw.schema import jobs

router = APIRouter(prefix="/api/v1", tags=["intelligence"])
open_task = research_tasks.c.status.in_(("open", "in_review"))
vrev = vulnerability_revisions.c


def between(column, start, end):
    return (column >= start) & (column < end)


def daily_poc_observations(connection, start, end):
    # A bulletin can repeat its observation in later revisions and report several materials.
    # Count the first positive source statement once per bulletin, on its local ingestion day.
    snaps = source_snapshots.c
    claims = intelligence_claims.c
    observations = china_advisory_snapshots.c.disclosures
    china = select(snaps.record_id, snaps.id.label("snapshot_id"), snaps.fetched_at).select_from(
        source_snapshots.join(china_advisory_snapshots),
    ).where(or_(*(observations.contains([{"kind": "poc", "status": status}])
                  for status in ("reported", "public"))))
    international = select(snaps.record_id, snaps.id.label("snapshot_id"), snaps.fetched_at).select_from(
        source_snapshots.join(intelligence_claims),
    ).where(claims.field == "public_disclosure", claims.action != "retract",
            claims.value["kind"].astext == "poc", claims.value["status"].astext.in_(("reported", "public")))
    observed = union_all(china, international).subquery()
    first = select(observed).distinct(observed.c.record_id).order_by(
        observed.c.record_id, observed.c.fetched_at, observed.c.snapshot_id,
    ).subquery()
    items = rows(connection, select(
        first.c.snapshot_id, source_records.c.external_key, data_sources.c.key.label("source_key"),
        func.count().over().label("total"),
    ).select_from(first.join(source_records, source_records.c.id == first.c.record_id).join(data_sources))
        .where(between(first.c.fetched_at, start, end))
        .order_by(first.c.fetched_at.desc(), first.c.record_id).limit(8))
    if items:
        total = items[0]["total"]
        return total, [{key: value for key, value in item.items() if key != "total"} for item in items]
    # A completed empty collection and a checked bulletin without a PoC both establish coverage.
    covered = connection.scalar(select(or_(
        exists(select(1).select_from(disclosure_snapshot_reviews)),
        exists(select(1).select_from(observed)),
        exists(select(1).where(data_sources.c.key.in_(REVIEW_SOURCES), data_sources.c.last_success_at.is_not(None))),
    )))
    return (0 if covered else None), []


def remediation_queue(connection):
    latest_task = select(research_tasks.c.id).where(
        research_tasks.c.vulnerability_id == vulnerabilities.c.id, open_task,
    ).order_by(research_tasks.c.updated_at.desc(), research_tasks.c.id).limit(1).correlate(vulnerabilities)
    candidates = vulnerability_query.with_only_columns(
        vulnerabilities.c.cve_id, vrev.title, priority, vrev.kev_status, vrev.cvss_score,
        watched_match.label("watched_match"),
        vrev.projection["conflicts"]["cvss"].astext.is_not(None).label("score_conflicted"),
        vrev.effective_at,
        latest_task.scalar_subquery().label("open_task_id"),
    ).subquery()
    return rows(connection, select(candidates).where(candidates.c.priority.in_(("P1", "P2"))).order_by(
        candidates.c.priority, candidates.c.effective_at.desc(), candidates.c.cve_id,
    ).limit(8))


@router.get("/dashboard", dependencies=[Depends(expensive)])
def dashboard(date_: Annotated[date | None, Query(alias="date")] = None,
              timezone: Annotated[str, Query(max_length=64)] = "UTC"):
    try:
        zone = ZoneInfo(timezone)
        day = date_ or datetime.now(zone).date()
        start = datetime.combine(day, time.min, zone).astimezone(UTC)
        end = datetime.combine(day + timedelta(days=1), time.min, zone).astimezone(UTC)
    except (ZoneInfoNotFoundError, ValueError, OverflowError):
        raise HTTPException(400, "invalid_date_or_timezone") from None

    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        active = vulnerabilities.join(vulnerability_revisions, vulnerabilities.c.current_revision_id == vrev.id)
        eligible = vrev.lifecycle_status != "rejected"
        scored = eligible & known_score
        summary = dict(connection.execute(select(
            func.count().label("total_cves"),
            func.count().filter(between(vulnerabilities.c.first_seen_at, start, end)).label("new_cves"),
            func.count().filter(vrev.kev_status == "listed").label("kev_listed"),
            func.count().filter(watched_match).label("watched_matches"),
            func.count().filter(eligible).label("eligible_cves"),
            func.count().filter(scored).label("scored_cves"),
            func.count().filter(scored & vrev.severity.in_(("high", "critical"))).label("high_risk_cves"),
        ).select_from(active)).mappings().one())
        summary["updated_cves"] = connection.scalar(select(func.count(func.distinct(vrev.vulnerability_id)))
            .where(vrev.revision_no > 1, between(vrev.effective_at, start, end)))
        summary["watch_configured"] = bool(connection.scalar(select(
            exists(select(1).where(component_watches.c.enabled.is_(True))),
        )))
        summary["pending_reviews"] = connection.scalar(select(func.count()).select_from(ai_runs.join(jobs)).where(
            jobs.c.state == "succeeded", ~exists(select(1).where(ai_reviews.c.ai_run_id == ai_runs.c.id)),
        ))
        latest = connection.execute(select(reports.c.id, reports.c.report_date, reports.c.published_revision_id)
            .where(reports.c.published_revision_id.is_not(None)).order_by(reports.c.published_at.desc(), reports.c.id).limit(1)).mappings().first()
        summary["latest_published_report"] = dict(latest) if latest else None
        summary["recent"] = rows(connection, vulnerability_query.order_by(
            vrev.effective_at.desc(), vulnerabilities.c.id,
        ).limit(8))
        attach_disclosure(connection, summary["recent"])
        summary["sources"] = source_rows(connection)
        catalogue_ready = bool(summary["total_cves"]) or any(
            source["last_success_at"] for source in summary["sources"] if source["key"] != "epss"
        )
        high_risk = summary.pop("high_risk_cves")
        scored_cves = summary.pop("scored_cves")
        eligible_cves = summary.pop("eligible_cves")
        scores_ready = scored_cves or (catalogue_ready and not eligible_cves)
        new_pocs, summary["new_poc_evidence"] = daily_poc_observations(connection, start, end)
        summary["metrics"] = {
            "new_cves": summary["new_cves"] if catalogue_ready else None,
            "high_risk_cves": high_risk if scores_ready else None,
            "new_poc_disclosures": new_pocs,
            "open_research_tasks": connection.scalar(select(func.count()).select_from(research_tasks).where(open_task)),
        }
        summary["remediation_queue"] = remediation_queue(connection)
    return {"data": {**summary, "date": day, "timezone": timezone,
                     "watched_component_hits": summary["watched_matches"], "window_start": start, "window_end": end}}
