"""Notification operations and bounded, authenticated n8n delivery callbacks."""
import time
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import func, select, update

from ciw import auth
from ciw.config import engine
from ciw.intel_api import Cursor, IdempotencyKey, Limit, Session, page
from ciw.notification_config import configuration, secret_key, verified
from ciw.notification_jobs import apply_callback, delivery_query, queue_generation
from ciw.notification_schema import notification_deliveries as deliveries
from ciw.research_api import audit, replay


router = APIRouter(prefix="/api/v1", tags=["notifications"])


class Retry(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    generation: Annotated[int, Field(strict=True, ge=1)]
    unsent_evidence: Annotated[str, Field(min_length=1, max_length=400)]


class Callback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_key: Annotated[str, Field(pattern=r"^report:[a-f0-9-]{36}$")]
    generation: Annotated[int, Field(strict=True, ge=1)]
    status: Literal["accepted", "confirmed", "failed", "unknown"]
    provider_ref: Annotated[str, Field(pattern=r"^[0-9]{1,32}$")] | None = None

    @model_validator(mode="after")
    def message_id(self):
        if (self.status == "confirmed") != (self.provider_ref is not None):
            raise ValueError("confirmed callback requires the Telegram message ID")
        return self


def admin(current):
    if current[0]["role"] != "admin":
        raise HTTPException(403, "admin_required")
    return current[0]["id"]


@router.get("/notifications")
def list_notifications(current: Session, cursor: Cursor = None, limit: Limit = 25):
    admin(current)
    with engine().connect() as connection:
        return page(connection, delivery_query(), deliveries.c.id, cursor, limit, ["notifications"], UUID, True)


@router.post("/notifications/{delivery_id}/retry", status_code=202)
def retry(delivery_id: UUID, body: Retry, current: Session, key: IdempotencyKey, request: Request, response: Response):
    actor = admin(current)
    auth.limit("submit", str(actor), 10)
    scope = f"{actor}:notify:{delivery_id}"
    with engine().begin() as connection:
        digest, job_id = replay(connection, scope, key, body)
        if job_id is None:
            row = connection.execute(select(deliveries).where(deliveries.c.id == delivery_id)
                                     .with_for_update()).mappings().one_or_none()
            if row is None:
                raise HTTPException(404, "notification_not_found")
            if row["state"] not in {"failed", "unknown"} or row["delivery_generation"] != body.generation:
                raise HTTPException(409, "notification_retry_conflict")
            generation = body.generation + 1
            connection.execute(update(deliveries).where(deliveries.c.id == delivery_id).values(
                state="pending", delivery_generation=generation, last_error_code=None, accepted_at=None,
                confirmation_due_at=None, confirmed_at=None, provider_ref=None, updated_at=func.now(),
            ))
            job_id = queue_generation(connection, delivery_id, generation, actor)
            audit(connection, actor, request, "delivery.retry", "notification", delivery_id,
                  {"generation": generation, "unsent_evidence": body.unsent_evidence},
                  idem_scope=scope, idem_key=key, request_hash=digest, response_ref={"id": str(job_id)})
    response.headers["Location"] = f"/api/v1/jobs/{job_id}"
    return {"data": {"job_id": job_id}}


@router.post("/integrations/n8n/delivery-status", dependencies=[Depends(auth.ip_limited)])
async def delivery_status(request: Request):
    key = secret_key(configuration().n8n_callback_secret)
    if not key:
        raise HTTPException(503, "callback_not_configured")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 2048:
            raise HTTPException(413, "callback_too_large")
        body.extend(chunk)
    stamp = request.headers.get("X-CIW-Timestamp", "")
    signature = request.headers.get("X-CIW-Signature", "")
    if not verified(key, stamp, signature, body, time.time()):
        raise HTTPException(401, "invalid_signature")
    try:
        callback = Callback.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "invalid_callback") from None
    return await run_in_threadpool(record_callback, callback)


def record_callback(callback):
    auth.limit("callback", "n8n", 60)
    with engine().begin() as connection:
        return {"data": apply_callback(connection, callback)}
