"""Manual patch/configuration assessments and first-observed advisory trends."""

from datetime import UTC, date, datetime, time, timedelta
import hashlib
import json
from typing import Annotated, Literal
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Date, cast, exists, func, select, update

from ciw.config import engine
from ciw.intel_api import (CVE_PATTERN, Cursor, IdempotencyKey, Limit, SEVERITIES, Session,
                          expensive, one, page)
from ciw.intel_schema import affected_ranges, component_watches, components, vulnerabilities, vulnerability_revisions
from ciw.research_schema import research_results, research_tasks
from ciw.schema import audit_events

router = APIRouter(prefix="/api/v1", tags=["research"])
TaskStatus = Literal["open", "in_review", "closed"]
tasks = research_tasks.c
results = research_results.c
task_query = select(research_tasks, vulnerabilities.c.cve_id).join(vulnerabilities)


class StrictForm(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TaskInput(StrictForm):
    cve_id: Annotated[str, Field(pattern=CVE_PATTERN)]
    title: Annotated[str, Field(min_length=1, max_length=180)]
    objective: Annotated[str, Field(min_length=1, max_length=2400)]


class TaskChange(StrictForm):
    status: TaskStatus


class ResultInput(StrictForm):
    method_kind: Literal["patch", "configuration", "inventory"]
    environment_summary: Annotated[str, Field(min_length=1, max_length=1800)]
    observed_at: AwareDatetime
    outcome: Literal["confirmed", "inconclusive", "failed"]
    evidence_summary: Annotated[str, Field(min_length=1, max_length=2400)]
    supersedes_id: UUID | None = None


def task_row(connection, task_id, *, lock=False):
    query = task_query.where(tasks.id == task_id)
    if lock:
        query = query.with_for_update(of=research_tasks)
    return one(connection, query, "research_task_not_found")


def replay(connection, scope, key, body):
    encoded = json.dumps(body.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(encoded).hexdigest()
    lock_id = int.from_bytes(hashlib.sha256(f"{scope}:{key}".encode()).digest()[:8], signed=True)
    connection.execute(select(func.pg_advisory_xact_lock(lock_id)))
    previous = connection.execute(select(audit_events.c.request_hash, audit_events.c.response_ref).where(
        audit_events.c.idem_scope == scope, audit_events.c.idem_key == key,
    )).one_or_none()
    if previous and previous.request_hash != digest:
        raise HTTPException(409, "idempotency_conflict")
    return digest, UUID(previous.response_ref["id"]) if previous else None


def audit(connection, actor, request, action, resource_type, resource_id, details, **idem):
    connection.execute(audit_events.insert().values(
        id=uuid4(), actor_user_id=actor, request_id=request.state.request_id,
        action=action, object_type=resource_type, object_id=resource_id, safe_details=details, **idem,
    ))


@router.get("/research-tasks")
def task_list(_current: Session, status: TaskStatus | None = None, cursor: Cursor = None, limit: Limit = 25):
    query = task_query.where(tasks.status == status) if status else task_query
    with engine().connect() as connection:
        return page(connection, query, tasks.id, cursor, limit, ["research", status], UUID, descending=True)


@router.post("/research-tasks", status_code=201)
def create_task(body: TaskInput, current: Session, key: IdempotencyKey, request: Request, response: Response):
    actor = current[0]["id"]
    scope = f"{actor}:research.create"
    with engine().begin() as connection:
        digest, task_id = replay(connection, scope, key, body)
        if task_id is None:
            target = one(connection, select(vulnerabilities.c.id).where(vulnerabilities.c.cve_id == body.cve_id),
                         "cve_not_found")
            task_id = uuid4()
            connection.execute(research_tasks.insert().values(
                id=task_id, vulnerability_id=target["id"], owner_id=actor, title=body.title, objective=body.objective,
            ))
            audit(connection, actor, request, "research.create", "research_task", task_id, {},
                  idem_scope=scope, idem_key=key, request_hash=digest, response_ref={"id": str(task_id)})
        data = task_row(connection, task_id)
    response.headers["ETag"] = f'"{data["lock_version"]}"'
    return {"data": data}


@router.get("/research-tasks/{task_id}")
def read_task(task_id: UUID, _current: Session, response: Response):
    with engine().connect() as connection:
        data = task_row(connection, task_id)
    response.headers["ETag"] = f'"{data["lock_version"]}"'
    return {"data": data}


@router.patch("/research-tasks/{task_id}")
def change_task(task_id: UUID, body: TaskChange, current: Session, request: Request, response: Response,
                if_match: Annotated[str | None, Header()] = None):
    if if_match is None:
        raise HTTPException(428, "version_required")
    with engine().begin() as connection:
        data = task_row(connection, task_id, lock=True)
        if if_match != f'"{data["lock_version"]}"':
            raise HTTPException(412, "version_conflict")
        if body.status != data["status"]:
            connection.execute(update(research_tasks).where(tasks.id == task_id).values(
                lock_version=tasks.lock_version + 1, status=body.status, updated_at=func.now(),
            ))
            audit(connection, current[0]["id"], request, "research.status", "research_task", task_id,
                  {"before": data["status"], "after": body.status})
            data = task_row(connection, task_id)
    response.headers["ETag"] = f'"{data["lock_version"]}"'
    return {"data": data}


@router.get("/research-tasks/{task_id}/results")
def list_results(task_id: UUID, _current: Session, cursor: Cursor = None, limit: Limit = 25):
    with engine().connect() as connection:
        task_row(connection, task_id)
        return page(connection, select(research_results).where(results.research_task_id == task_id),
                    results.id, cursor, limit, ["results", task_id], UUID, descending=True)


@router.post("/research-tasks/{task_id}/results", status_code=201)
def add_result(task_id: UUID, body: ResultInput, current: Session, key: IdempotencyKey, request: Request):
    actor = current[0]["id"]
    scope = f"{actor}:result:{task_id}"
    with engine().begin() as connection:
        digest, result_id = replay(connection, scope, key, body)
        if result_id:
            return {"data": one(connection, select(research_results).where(results.id == result_id), "result_not_found")}
        task = task_row(connection, task_id, lock=True)
        if task["status"] == "closed":
            raise HTTPException(409, "research_task_closed")
        if body.supersedes_id:
            one(connection, select(results.id).where(results.id == body.supersedes_id,
                                                      results.research_task_id == task_id), "result_not_found")
            if connection.scalar(select(results.id).where(results.supersedes_id == body.supersedes_id)):
                raise HTTPException(409, "result_already_corrected")
        result_id = uuid4()
        data = connection.execute(research_results.insert().values(
            id=result_id, research_task_id=task_id, recorded_by=actor, **body.model_dump(),
        ).returning(research_results)).mappings().one()
        audit(connection, actor, request, "research.result", "research_result", result_id,
              {"task_id": str(task_id)}, idem_scope=scope, idem_key=key,
              request_hash=digest, response_ref={"id": str(result_id)})
    return {"data": dict(data)}


@router.get("/trends", dependencies=[Depends(expensive)])
def trends(from_: Annotated[date, Query(alias="from")], to: date,
           timezone: Annotated[str, Query(min_length=1, max_length=64)] = "UTC",
           bucket: Literal["day", "week"] = "day", metric: Literal["new_cves", "updated_cves"] = "new_cves",
           ecosystem: Literal["maven", "composer"] | None = None, component_id: UUID | None = None,
           severity: SEVERITIES | None = None):
    if not 1 <= (to - from_).days <= 366:
        raise HTTPException(400, "invalid_date_range")
    try:
        zone = ZoneInfo(timezone)
        start = datetime.combine(from_, time.min, zone).astimezone(UTC)
        end = datetime.combine(to, time.min, zone).astimezone(UTC)
        first_bucket = from_ if bucket == "day" else from_ - timedelta(days=from_.weekday())
    except (OverflowError, ValueError, ZoneInfoNotFoundError):
        raise HTTPException(400, "invalid_date_or_timezone") from None
    revisions = vulnerability_revisions.c
    target = vulnerabilities.c.id
    if metric == "updated_cves":
        when = revisions.effective_at
        source = vulnerabilities.join(vulnerability_revisions, revisions.vulnerability_id == target)
        revision_condition = revisions.revision_no > 1
    else:
        when = vulnerabilities.c.first_seen_at
        source = vulnerabilities.join(vulnerability_revisions, revisions.vulnerability_id == target)
        revision_condition = revisions.revision_no == 1
    period = cast(func.date_trunc(bucket, func.timezone(timezone, when)), Date)
    query = select(period.label("period"), func.count(func.distinct(target)).label("count")).select_from(source)
    query = query.where(revision_condition, when >= start, when < end)
    if severity:
        query = query.where(revisions.severity.is_(None) if severity == "unknown" else revisions.severity == severity)
    if component_id or ecosystem:
        matches = select(1).select_from(affected_ranges.join(components)).where(
            affected_ranges.c.vulnerability_id == target, affected_ranges.c.status == "asserted")
        if component_id:
            matches = matches.where(components.c.id == component_id)
        if ecosystem:
            matches = matches.where(components.c.ecosystem == ecosystem)
        query = query.where(exists(matches))
    with engine().connect() as connection:
        counts = dict(connection.execute(query.group_by(period)).tuples().all())
    step = 1 if bucket == "day" else 7
    points = [{"date": first_bucket + timedelta(days=i), "count": counts.get(first_bucket + timedelta(days=i), 0)}
              for i in range(0, (to - first_bucket).days, step)]
    return {"data": {"from": from_, "to": to, "timezone": timezone, "bucket": bucket,
                     "metric": metric, "points": points}}

@router.get("/component-hotspots", dependencies=[Depends(expensive)])
def component_hotspots(days: Literal["7", "30"] = "7"):
    duration = int(days)
    end = datetime.now(UTC)
    start = end - timedelta(days=duration)
    component, revision = components.c, vulnerability_revisions.c
    count = func.count(func.distinct(vulnerabilities.c.id))
    high = count.filter(revision.severity.in_(("high", "critical")),
                        revision.projection["conflicts"]["cvss"].astext.is_(None))
    matches = affected_ranges.join(components).outerjoin(component_watches).join(
        vulnerabilities, affected_ranges.c.vulnerability_id == vulnerabilities.c.id,
    ).join(vulnerability_revisions, vulnerabilities.c.current_revision_id == revision.id)
    query = select(
        component.id.label("component_id"), component.ecosystem, component.namespace, component.name,
        count.label("cve_count"), high.label("high_count"),
        func.coalesce(component_watches.c.enabled, False).label("watched"),
    ).select_from(matches).where(
        affected_ranges.c.status == "asserted", revision.lifecycle_status != "rejected",
        revision.effective_at >= start, revision.effective_at < end,
    ).group_by(component.id, component_watches.c.enabled).order_by(
        count.desc(), high.desc(), component.purl, component.id,
    ).limit(20)
    with engine().connect() as conn:
        items = [dict(row) for row in conn.execute(query).mappings()]
    return {"data": {"days": duration, "from": start, "to": end, "items": items}}
