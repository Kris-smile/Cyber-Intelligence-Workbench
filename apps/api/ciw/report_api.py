"""Daily report editorial workflow and shared workspace schedule."""
from datetime import UTC, date, datetime, time
from typing import Annotated
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator
from sqlalchemy import func, select, update

from ciw import auth
from ciw.ai_model import current_profile, digest
from ciw.ai_schema import ai_reviews, ai_runs
from ciw.config import engine, settings
from ciw.intel_api import Cursor, IdempotencyKey, Limit, Session, one, page, rows
from ciw.notification_config import delivery_configured
from ciw.notification_jobs import enqueue_publication
from ciw.report_jobs import next_due, queue_report, store_revision
from ciw.report_schema import report_items, report_revisions, reports, workspace_settings
from ciw.research_api import audit, replay

router = APIRouter(prefix="/api/v1", tags=["reports"])
# The schema uses a boolean singleton; audit_events uses UUID identities.
WORKSPACE_SETTINGS_ID = UUID(int=1)
IfMatch = Annotated[str | None, Header(alias="If-Match", max_length=32)]


class Form(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def valid_timezone(value):
    if value is not None:
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("invalid timezone") from None
    return value


class Generate(Form):
    report_date: date = Field(ge=date(2, 1, 1), le=date(9998, 12, 31))
    timezone: str = Field(min_length=1, max_length=64)
    _zone = field_validator("timezone")(valid_timezone)


class Edit(Form):
    body_markdown: str = Field(min_length=1, max_length=32000)
    ai_run_id: UUID | None = None


class Publish(Form):
    revision_id: UUID


class Schedule(Form):
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    daily_time: str | None = Field(default=None, pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    auto_triage_enabled: StrictBool | None = None
    intel_auto_sync: StrictBool | None = None
    schedule_enabled: StrictBool | None = None
    notifications_enabled: StrictBool | None = None
    _zone = field_validator("timezone")(valid_timezone)

    @model_validator(mode="after")
    def has_changes(self):
        if not self.model_fields_set or any(getattr(self, key) is None for key in self.model_fields_set):
            raise ValueError("required update")
        return self


def check_version(tag, version):
    if tag is None:
        raise HTTPException(428, "version_required")
    if tag != f'"{version}"':
        raise HTTPException(412, "version_conflict")


def report_row(conn, report_id, *, lock=False):
    stmt = select(reports).where(reports.c.id == report_id)
    return one(conn, stmt.with_for_update() if lock else stmt, "report_not_found")


def revision(conn, id_):
    row = one(conn, select(report_revisions).where(report_revisions.c.id == id_), "revision_not_found")
    row["items"] = rows(conn, select(report_items).where(report_items.c.report_revision_id == id_)
                        .order_by(report_items.c.rank))
    return row


@router.get("/reports")
def report_list(_current: Session, cursor: Cursor = None, limit: Limit = 25):
    with engine().connect() as conn:
        return page(conn, select(reports), reports.c.report_date, cursor, limit, ["reports"], date.fromisoformat, True)


@router.post("/reports/generate", status_code=202)
def generate(body: Generate, current: Session, key: IdempotencyKey, request: Request, response: Response):
    actor = current[0]["id"]
    auth.limit("submit", str(actor), 10)
    with engine().begin() as conn:
        job_id = queue_report(conn, body.report_date, body.timezone, digest([str(actor), key]), actor, request.state.request_id)
    response.headers["Location"] = f"/api/v1/jobs/{job_id}"
    return {"data": {"job_id": job_id}}


@router.get("/reports/{report_id}")
def read_report(report_id: UUID, _current: Session, response: Response, revision_id: UUID | None = None):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        data = report_row(conn, report_id)
        current_id, published_id = data["current_draft_id"], data["published_revision_id"]
        if revision_id:
            owned = one(conn, select(report_revisions.c.id).where(report_revisions.c.report_id == report_id,
                        report_revisions.c.id == revision_id), "revision_not_found")
            data["selected_revision"] = revision(conn, owned["id"])
        data["current_draft"] = revision(conn, current_id) if current_id else None
        data["published_revision"] = (data["current_draft"] if published_id == current_id else
                                      revision(conn, published_id) if published_id else None)
    response.headers["ETag"] = f'"{data["lock_version"]}"'
    return {"data": data}


@router.get("/reports/{report_id}/revisions")
def history(report_id: UUID, _current: Session, cursor: Cursor = None, limit: Limit = 25):
    with engine().connect() as conn:
        report_row(conn, report_id)
        query = select(report_revisions).where(report_revisions.c.report_id == report_id)
        return page(conn, query, report_revisions.c.revision_no, cursor, limit, ["report_revisions", report_id], int, True)


def accepted_summary(conn, run_id, items):
    run = one(conn, select(ai_runs.c.vulnerability_revision_id, ai_runs.c.output).where(ai_runs.c.id == run_id)
              .with_for_update(), "analysis_not_found")
    review = conn.scalar(select(ai_reviews.c.decision).where(ai_reviews.c.ai_run_id == run_id)
                         .order_by(ai_reviews.c.created_at.desc(), ai_reviews.c.id.desc()).limit(1))
    targets = {i["vulnerability_revision_id"] for i in items if i["vulnerability_revision_id"]}
    if review != "accepted" or run["vulnerability_revision_id"] not in targets or not run["output"]:
        raise HTTPException(409, "analysis_not_eligible")
    return run["output"]["summary"]


@router.post("/reports/{report_id}/revisions", status_code=201)
def edit(report_id: UUID, body: Edit, current: Session, key: IdempotencyKey, request: Request, if_match: IfMatch = None):
    actor = current[0]["id"]
    scope = f"{actor}:report.edit:{report_id}"
    with engine().begin() as conn:
        fingerprint, revision_id = replay(conn, scope, key, body)
        if revision_id:
            return {"data": {"id": revision_id}}
        report = report_row(conn, report_id, lock=True)
        check_version(if_match, report["lock_version"])
        parent = revision(conn, report["current_draft_id"])
        items = [{k: v for k, v in item.items() if k not in {"id", "report_revision_id", "rank"}} for item in parent["items"]]
        content = body.body_markdown
        if body.ai_run_id:
            content += "\n\n## 人工采纳的 AI 研判\n" + accepted_summary(conn, body.ai_run_id, items)
        revision_id = store_revision(conn, report, actor, content, parent["input_manifest"], items, body.ai_run_id)
        audit(conn, actor, request, "report.edit", "report_revision", revision_id,
              {"parent_revision_id": str(parent["id"])}, idem_scope=scope, idem_key=key, request_hash=fingerprint,
              response_ref={"id": str(revision_id)})
    return {"data": {"id": revision_id}}


@router.post("/reports/{report_id}/publish")
def publish(report_id: UUID, body: Publish, current: Session, key: IdempotencyKey, request: Request,
            if_match: IfMatch = None):
    actor = current[0]["id"]
    scope = f"{actor}:report.publish:{report_id}"
    with engine().begin() as conn:
        fingerprint, prior_id = replay(conn, scope, key, body)
        if prior_id:
            return {"data": {"id": prior_id}}
        report = report_row(conn, report_id, lock=True)
        check_version(if_match, report["lock_version"])
        if body.revision_id != report["current_draft_id"]:
            raise HTTPException(409, "publish_current_draft_required")
        if report["published_revision_id"] != body.revision_id:
            conn.execute(update(reports).where(reports.c.id == report_id).values(
                published_revision_id=body.revision_id, published_at=func.now(), published_by=actor,
                updated_at=func.now(), lock_version=reports.c.lock_version + 1))
            cfg = conn.execute(select(workspace_settings).with_for_update(read=True)).mappings().one()
            if cfg["notifications_enabled"]:
                enqueue_publication(conn, report_id, body.revision_id, report["report_date"], actor)
        audit(conn, actor, request, "report.publish", "report_revision", body.revision_id,
              {"report_id": str(report_id)}, idem_scope=scope, idem_key=key, request_hash=fingerprint,
              response_ref={"id": str(body.revision_id)})
    return {"data": {"id": body.revision_id}}


def public_settings(row, response):
    data = dict(row)
    data.pop("singleton")
    if data["intel_auto_sync"] is None:
        data["intel_auto_sync"] = settings().intel_auto_sync
    data["auto_triage_enabled"] = data.pop("auto_triage_owner_id") is not None
    data["auto_triage_ready"] = current_profile() is not None
    data["daily_time"] = data["daily_time"].strftime("%H:%M")
    data["notification_configured"] = delivery_configured()
    response.headers["ETag"] = f'"{data["settings_version"]}"'
    return {"data": data}


@router.get("/settings")
def settings_read(_current: Session, response: Response):
    with engine().connect() as conn:
        return public_settings(conn.execute(select(workspace_settings)).mappings().one(), response)


@router.patch("/settings")
def save_settings(body: Schedule, current: Session, request: Request, response: Response, if_match: IfMatch = None):
    user = current[0]
    if user["role"] != "admin":
        raise HTTPException(403, "admin_required")
    with engine().begin() as conn:
        row = conn.execute(select(workspace_settings).with_for_update()).mappings().one()
        check_version(if_match, row["settings_version"])
        changes = body.model_dump(exclude_unset=True)
        if "auto_triage_enabled" in changes:
            enabled = changes.pop("auto_triage_enabled")
            if enabled and current_profile() is None:
                raise HTTPException(409, "model_unavailable")
            changes["auto_triage_owner_id"] = (row["auto_triage_owner_id"] or user["id"]) if enabled else None
        if changes.get("notifications_enabled") and not delivery_configured():
            raise HTTPException(409, "notification_unconfigured")
        if "daily_time" in changes:
            changes["daily_time"] = time.fromisoformat(changes["daily_time"])
        changes = {k: v for k, v in changes.items() if v != row[k]}
        if not changes:
            return public_settings(row, response)
        if changes.keys() & {"schedule_enabled", "daily_time", "timezone"}:
            cfg = {**row, **changes}
            changes["next_daily_due_at"] = (next_due(datetime.now(UTC), cfg["daily_time"], ZoneInfo(cfg["timezone"]))
                                              if cfg["schedule_enabled"] else None)
        result = conn.execute(update(workspace_settings).where(workspace_settings.c.singleton)
            .values(**changes, changed_by=user["id"], settings_version=row["settings_version"] + 1)
            .returning(workspace_settings)).mappings().one()
        audit(conn, user["id"], request, "settings.update", "workspace_settings", WORKSPACE_SETTINGS_ID,
              {"fields": sorted(changes), "version": result["settings_version"]})
        return public_settings(result, response)
