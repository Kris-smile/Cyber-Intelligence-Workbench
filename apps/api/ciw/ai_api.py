"""Shared-workspace analysis runs and append-only, attributed human reviews."""
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator
from sqlalchemy import case, func, select

from ciw import ai_model, auth
from ciw.ai_jobs import check_excerpt, submit_analysis
from ciw.ai_schema import ai_reviews, ai_runs, model_profiles
from ciw.config import engine
from ciw.intel_api import Cursor, IdempotencyKey, Limit, Session, one, page, rows
from ciw.schema import audit_events, jobs

router = APIRouter(prefix="/api/v1", tags=["analysis"])
AgentKey = Literal["vulnerability_triage", "defensive_static_review", "disclosure_suggestion"]
ReviewStatus = Literal["pending", "accepted", "rejected", "needs_changes"]


class Submission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_key: AgentKey
    model_profile_key: Literal["workspace"]
    vulnerability_revision_id: UUID | None = None
    artifact_revision_id: UUID | None = None
    snapshot_id: UUID | None = None
    excerpt_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None
    redacted_excerpt: Annotated[str | None, Field(max_length=800)] = None
    excerpt_consent: StrictBool = False

    @model_validator(mode="after")
    def verify_target(self):
        targets = (self.vulnerability_revision_id, self.artifact_revision_id, self.snapshot_id)
        if sum(target is not None for target in targets) != 1:
            raise ValueError("expected one analysis target")
        if self.agent_key == "vulnerability_triage":
            if not self.vulnerability_revision_id or self.excerpt_id is not None or self.redacted_excerpt is not None or self.excerpt_consent:
                raise ValueError("invalid triage input")
        elif self.agent_key == "defensive_static_review":
            if not self.artifact_revision_id or self.excerpt_id is not None or not self.excerpt_consent:
                raise ValueError("invalid excerpt target or consent")
            check_excerpt(self.redacted_excerpt)
        elif not self.snapshot_id or not self.excerpt_id or not self.excerpt_consent or self.redacted_excerpt is not None:
            raise ValueError("expected a consented excerpt from this snapshot")
        return self


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["accepted", "rejected", "needs_changes"]
    note: Annotated[str | None, Field(max_length=400)] = None


def actor_id(current):
    if current[0]["role"] not in {"admin", "analyst"}:
        raise HTTPException(403, "analyst_required")
    return current[0]["id"]


@router.get("/model-profiles")
def profiles(_current: Session):
    profile = ai_model.current_profile()
    return {"data": [profile.public()] if profile else []}


@router.post("/ai-runs", status_code=202)
def submit(body: Submission, current: Session, key: IdempotencyKey, request: Request, response: Response):
    actor = actor_id(current)
    auth.limit("submit", str(actor), 10)
    result = submit_analysis(body, actor, key, request.state.request_id)
    response.headers["Location"] = f"/api/v1/jobs/{result['job_id']}"
    return {"data": result}


latest_review = select(ai_reviews.c.decision).where(ai_reviews.c.ai_run_id == ai_runs.c.id).order_by(
    ai_reviews.c.created_at.desc(), ai_reviews.c.id.desc(),
).limit(1).correlate(ai_runs).scalar_subquery()
run_review_status = case((jobs.c.state == "succeeded", func.coalesce(latest_review, "pending")))
summary_query = select(
    ai_runs.c.id, ai_runs.c.job_id, ai_runs.c.created_at, ai_runs.c.agent_key, ai_runs.c.vulnerability_revision_id,
    ai_runs.c.artifact_revision_id, ai_runs.c.snapshot_id, jobs.c.state, jobs.c.last_error_code,
    run_review_status.label("review_status"),
).join(jobs, ai_runs.c.job_id == jobs.c.id)


@router.get("/ai-runs")
def list_runs(_current: Session, cursor: Cursor = None, limit: Limit = 25,
              agent_key: AgentKey | None = None, review_status: ReviewStatus | None = None):
    query = summary_query
    scope = ["ai-runs"]
    if agent_key:
        query = query.where(ai_runs.c.agent_key == agent_key)
        scope.extend(["agent", agent_key])
    if review_status:
        query = query.where(run_review_status == review_status)
        scope.extend(["review", review_status])
    with engine().connect() as connection:
        return page(connection, query, ai_runs.c.id, cursor, limit, scope, UUID, True)


@router.get("/ai-runs/{run_id}")
def detail(run_id: UUID, _current: Session):
    query = summary_query.join(model_profiles, model_profiles.c.id == ai_runs.c.model_profile_id).add_columns(
        ai_runs.c.inputs, ai_runs.c.output, ai_runs.c.usage, ai_runs.c.prompt_version, ai_runs.c.schema_version,
        ai_runs.c.completed_at, ai_runs.c.requested_by, model_profiles.c.provider, model_profiles.c.model_id,
        model_profiles.c.config_version,
    )
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        run = one(connection, query.where(ai_runs.c.id == run_id), "analysis_not_found")
        run["reviews"] = rows(connection, select(ai_reviews).where(ai_reviews.c.ai_run_id == run_id)
            .order_by(ai_reviews.c.created_at.desc(), ai_reviews.c.id.desc()).limit(100))
    return {"data": run}


@router.post("/ai-runs/{run_id}/reviews", status_code=201)
def review(run_id: UUID, body: Review, current: Session, key: IdempotencyKey, request: Request):
    actor = actor_id(current)
    auth.limit("submit", str(actor), 10)
    scope = f"ai.review:{actor}:{run_id}"
    fingerprint = ai_model.digest(body.model_dump())
    with engine().begin() as connection:
        run = one(connection, select(ai_runs.c.id, ai_runs.c.agent_key, ai_runs.c.output, jobs.c.state)
                  .join(jobs).where(ai_runs.c.id == run_id)
                  .with_for_update(of=ai_runs), "analysis_not_found")
        if run["state"] != "succeeded":
            raise HTTPException(409, "analysis_not_completed")
        if (run["agent_key"] == "disclosure_suggestion" and body.decision == "accepted"
                and (run["output"] or {}).get("status") not in {"public", "reported", "withdrawn"}):
            raise HTTPException(409, "disclosure_evidence_insufficient")
        prior = connection.execute(select(audit_events.c.request_hash, audit_events.c.response_ref)
            .where(audit_events.c.idem_scope == scope, audit_events.c.idem_key == key)).one_or_none()
        if prior:
            if prior.request_hash != fingerprint:
                raise HTTPException(409, "idempotency_conflict")
            return {"data": prior.response_ref}
        review_id = uuid4()
        connection.execute(ai_reviews.insert().values(
            id=review_id, ai_run_id=run_id, reviewer_id=actor, decision=body.decision, note=body.note,
            created_at=func.clock_timestamp(),
        ))
        data = {"id": str(review_id)}
        connection.execute(audit_events.insert().values(
            id=uuid4(), actor_user_id=actor, request_id=request.state.request_id, action="ai.review",
            object_type="ai_run", object_id=run_id, idem_scope=scope, idem_key=key,
            request_hash=fingerprint, response_ref=data, safe_details={"decision": body.decision},
        ))
    return {"data": data}
