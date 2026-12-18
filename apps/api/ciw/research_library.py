"""Read-only index of researched vulnerabilities and independent native advisory observations."""
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Uuid, exists, func, literal, or_, select, true, union_all

from ciw.china_schema import china_advisory_snapshots, china_observations
from ciw.config import engine
from ciw.public_poc import report_identifiers
from ciw.intel_api import Search, expensive, rows
from ciw.intel_schema import source_records, source_snapshots, vulnerabilities, vulnerability_revisions
from ciw.research_schema import research_results, research_tasks

router = APIRouter()
PAGE_SIZE = 25


def catalog_records(term):
    task, result = research_tasks.c, research_results.c
    vuln, rev = vulnerabilities.c, vulnerability_revisions.c
    base = vulnerabilities.join(vulnerability_revisions, rev.id == vuln.current_revision_id)
    candidates = select(vuln.id, vuln.cve_id, rev.title).select_from(base).where(
        exists(select(1).where(task.vulnerability_id == vuln.id)))
    if term:
        candidates = candidates.where(or_(
            vuln.cve_id.icontains(term, autoescape=True), rev.title.icontains(term, autoescape=True),
            exists(select(1).where(task.vulnerability_id == vuln.id, task.title.icontains(term, autoescape=True)))))
    entries = candidates.cte("researched")
    tasks = select(task.vulnerability_id, func.count().label("task_count"),
                   func.max(task.updated_at).label("task_updated")).select_from(
        research_tasks.join(entries, entries.c.id == task.vulnerability_id)
    ).group_by(task.vulnerability_id).cte("task_totals")
    superseding = research_results.alias("superseding")
    observations = select(task.vulnerability_id, result.id, result.research_task_id,
        result.method_kind, result.outcome, result.observed_at, result.created_at).select_from(
            research_results.join(research_tasks, task.id == result.research_task_id)
            .join(entries, entries.c.id == task.vulnerability_id)
        ).where(~exists(select(1).where(superseding.c.supersedes_id == result.id))).cte("observations")
    totals = select(observations.c.vulnerability_id, func.count().label("result_count"),
                    func.max(observations.c.created_at).label("result_updated")
                    ).group_by(observations.c.vulnerability_id).cte("result_totals")
    records = select(literal("cve").label("kind"), entries.c.id, entries.c.cve_id.label("identifier"),
        entries.c.cve_id, entries.c.title, tasks.c.task_count, func.coalesce(totals.c.result_count, 0).label("result_count"),
        func.greatest(tasks.c.task_updated, totals.c.result_updated).label("updated")
    ).select_from(entries.join(tasks, tasks.c.vulnerability_id == entries.c.id)
        .outerjoin(totals, totals.c.vulnerability_id == entries.c.id))
    return records, observations


def native_records(term):
    record, snap = source_records.c, source_snapshots.c
    current, note = china_advisory_snapshots.c, china_observations.c
    candidates = select(record.id, record.external_key, current.cve_id, current.title).select_from(
        source_records.join(china_advisory_snapshots, current.snapshot_id == record.current_snapshot_id)
    ).where(record.active)
    if term:
        candidates = candidates.where(or_(*(col.icontains(term, autoescape=True)
            for col in (record.external_key, current.cve_id, current.title))))
    entries = candidates.cte("native_candidates")
    # Keep observations recorded against earlier snapshots of the same bulletin.
    notes = select(snap.record_id, note.id, note.method_kind, note.outcome, note.observed_at, note.created_at).select_from(
        china_observations.join(source_snapshots, snap.id == note.snapshot_id).join(entries, entries.c.id == snap.record_id)
    ).cte("native_notes")
    totals = select(notes.c.record_id, func.count().label("result_count"),
        func.max(notes.c.created_at).label("updated")).group_by(notes.c.record_id).subquery()
    records = select(literal("china"), entries.c.id, entries.c.external_key, entries.c.cve_id,
        entries.c.title, literal(0), totals.c.result_count, totals.c.updated
    ).select_from(entries.join(totals, totals.c.record_id == entries.c.id))
    return records, notes


@router.get("/research-library", dependencies=[Depends(expensive)])
def research_library(q: Search = None, page: Annotated[int, Query(ge=1)] = 1):
    term = (q or "").strip()
    cves, observations = catalog_records(term)
    native, notes = native_records(term)
    entries = union_all(cves, native).cte("all_records")
    task = research_tasks.c
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        total = conn.scalar(select(func.count()).select_from(entries))
        pages = (total + PAGE_SIZE - 1) // PAGE_SIZE
        page = min(page, max(1, pages))
        visible = select(entries).order_by(entries.c.updated.desc(), entries.c.identifier).offset(
            (page - 1) * PAGE_SIZE).limit(PAGE_SIZE).cte("visible")
        latest_task = select(task.id).where(visible.c.kind == "cve", task.vulnerability_id == visible.c.id).order_by(
            task.updated_at.desc(), task.id.desc()).limit(1).correlate(visible).scalar_subquery()
        # Both detail forms sort by observation time, with insertion and ID resolving ties.
        history = union_all(select(literal("cve").label("kind"), observations.c.vulnerability_id.label("owner"),
            observations.c.id, observations.c.research_task_id.label("task_id"), observations.c.method_kind,
            observations.c.outcome, observations.c.observed_at, observations.c.created_at),
            select(literal("china"), notes.c.record_id, notes.c.id, literal(None, type_=Uuid), notes.c.method_kind,
                   notes.c.outcome, notes.c.observed_at, notes.c.created_at)).subquery()
        last = select(history).where(history.c.kind == visible.c.kind, history.c.owner == visible.c.id).order_by(
            history.c.observed_at.desc(), history.c.created_at.desc(), history.c.id.desc()
        ).limit(1).lateral()
        query = select(visible.c.kind, visible.c.identifier, visible.c.cve_id, visible.c.title,
                       visible.c.task_count, visible.c.result_count, latest_task.label("latest_task_id"),
                       last.c.method_kind, last.c.outcome, last.c.observed_at, last.c.task_id
                       ).select_from(visible.outerjoin(last, true())).order_by(visible.c.updated.desc(), visible.c.identifier)
        items = rows(conn, query)
        available = report_identifiers(conn, {item["cve_id"] or item["identifier"] for item in items})
    for item in items:
        item["research_report_available"] = (item["cve_id"] or item["identifier"]) in available
        latest = {key: item.pop(key) for key in ("method_kind", "outcome", "observed_at", "task_id")}
        item["latest_result"] = latest if latest["method_kind"] else None
    return {"data": {"total": total, "page": page, "total_pages": pages, "page_size": PAGE_SIZE, "items": items}}
