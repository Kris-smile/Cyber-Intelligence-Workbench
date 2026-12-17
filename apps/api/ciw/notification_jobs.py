"""Durable report delivery. PostgreSQL grants one send claim per event generation."""

from datetime import UTC, datetime, timedelta
import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert

from ciw.config import engine
from ciw.intel_jobs import LostLease, lease_filter, renew_lease
from ciw.notification_config import configuration, outbound_configured, secret_key, sign
from ciw.notification_schema import notification_deliveries as deliveries, notification_dispatches as dispatches
from ciw.schema import audit_events, jobs

NOTIFY = "report_notify"
CONFIRMATION_WINDOW = timedelta(minutes=10)


def queue_generation(connection, delivery_id, generation, actor):
    job_id = uuid4()
    connection.execute(jobs.insert().values(
        id=job_id, kind=NOTIFY, requested_by=actor, dedupe_key=f"{delivery_id}:{generation}",
        payload={"delivery_id": str(delivery_id), "generation": generation}, state="queued",
    ))
    connection.execute(dispatches.insert().values(job_id=job_id, delivery_id=delivery_id, generation=generation))
    return job_id


def enqueue_publication(connection, report_id, report_revision_id, report_date, actor_id):
    """Called inside the publication transaction when notifications are enabled."""
    delivery_id = connection.scalar(insert(deliveries).values(
        id=uuid4(), report_revision_id=report_revision_id, channel_key="telegram",
        event_key=f"report:{report_revision_id}", state="pending", delivery_generation=1,
    ).on_conflict_do_nothing(index_elements=["report_revision_id", "channel_key"]).returning(deliveries.c.id))
    if delivery_id:
        return queue_generation(connection, delivery_id, 1, actor_id)
    return None


def delivery_query():
    from ciw.report_schema import report_revisions, reports
    return select(deliveries, report_revisions.c.report_id, reports.c.report_date).select_from(
        deliveries.join(report_revisions, deliveries.c.report_revision_id == report_revisions.c.id)
        .join(reports, report_revisions.c.report_id == reports.c.id)
    )


def change_state(connection, row, state, **fields):
    connection.execute(update(deliveries).where(deliveries.c.id == row["id"]).values(
        state=state, updated_at=func.now(), **fields,
    ))
    connection.execute(audit_events.insert().values(
        id=uuid4(), actor_service="notification", action="delivery.state", object_type="notification",
        object_id=row["id"], safe_details={"state": state, "generation": row["delivery_generation"]},
    ))


def expire_deliveries():
    now = datetime.now(UTC)
    with engine().begin() as connection:
        # A worker may die before it records the first transport deadline.
        # The dispatcher eventually exhausts that generation's job leases.
        dispatch_exhausted = exists(select(1).select_from(dispatches.join(jobs)).where(
            dispatches.c.delivery_id == deliveries.c.id,
            dispatches.c.generation == deliveries.c.delivery_generation, jobs.c.state == "failed",
        ))
        expired = select(deliveries).where(
            deliveries.c.state.in_(("accepted", "pending")), or_(
                deliveries.c.confirmation_due_at <= now,
                (deliveries.c.confirmation_due_at.is_(None) & dispatch_exhausted),
            ),
        ).limit(50).with_for_update(skip_locked=True)
        for row in connection.execute(expired).mappings():
            change_state(connection, row, "unknown", last_error_code="confirmation_timeout", confirmation_due_at=None)


def apply_callback(connection, body):
    row = connection.execute(select(deliveries).where(
        deliveries.c.event_key == body.event_key,
    ).with_for_update()).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, "notification_not_found")
    state = row["state"]
    response = {"state": state, "send_allowed": False}
    if row["delivery_generation"] != body.generation or state in {"confirmed", "failed"}:
        return response
    now = datetime.now(UTC)
    if body.status == "accepted":
        if state == "pending":
            change_state(connection, row, "accepted", accepted_at=now,
                         confirmation_due_at=now + CONFIRMATION_WINDOW, last_error_code=None)
            return {"state": "accepted", "send_allowed": True}
    elif row["accepted_at"] is not None and state in {"accepted", "unknown"}:
        if state != body.status:
            change_state(connection, row, body.status, confirmation_due_at=None,
                         confirmed_at=now if body.status == "confirmed" else None, provider_ref=body.provider_ref,
                         last_error_code=None if body.status == "confirmed" else f"provider_{body.status}")
        return {"state": body.status, "send_allowed": False}
    return response


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def post_webhook(row):
    cfg = configuration()
    report_link = (f"{cfg.public_base_url.rstrip('/')}/#/reports/{row['report_id']}/revisions/{row['report_revision_id']}"
                   if cfg.public_base_url else None)
    event = json.dumps({
        "event_key": row["event_key"], "generation": row["delivery_generation"],
        "report_revision_id": str(row["report_revision_id"]), "title": f"{row['report_date']} 中文漏洞情报日报",
        "url": report_link,
    }, ensure_ascii=False, separators=(",", ":"))
    stamp = str(int(time.time()))
    signature = sign(secret_key(cfg.n8n_outbound_secret), stamp, event.encode())
    # Send the exact signed UTF-8 string in an envelope; the webhook JSON parser
    # can decode the outer object without changing the signed bytes.
    data = json.dumps({"timestamp": stamp, "signature": signature, "event": event}).encode()
    req = Request(cfg.n8n_webhook_url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=8) as reply:
        if not 200 <= reply.status < 300:
            raise OSError("webhook not acknowledged")


def execute_delivery(job, finish):
    with engine().begin() as connection:
        try:
            renew_lease(connection, job)
        except LostLease:
            return
        row = connection.execute(delivery_query().join(dispatches, dispatches.c.delivery_id == deliveries.c.id)
            .add_columns(dispatches.c.generation).where(dispatches.c.job_id == job["id"])
            .with_for_update(of=deliveries)).mappings().one()
        result = {"delivery_id": str(row["id"]), "generation": row["generation"]}
        if row["delivery_generation"] != row["generation"] or row["state"] != "pending":
            finish(job, connection=connection, result_ref=result)
            return
        if not outbound_configured():
            change_state(connection, row, "failed", last_error_code="notification_not_configured")
            finish(job, "notification_not_configured", retryable=False, connection=connection)
            return
        connection.execute(update(deliveries).where(deliveries.c.id == row["id"]).values(
            confirmation_due_at=datetime.now(UTC) + CONFIRMATION_WINDOW,
        ))
    error = None
    try:
        post_webhook(row)
    except (HTTPError, URLError, OSError, ValueError):
        error = "webhook_unacknowledged"
    with engine().begin() as connection:
        if connection.scalar(select(jobs.c.id).where(*lease_filter(job)).with_for_update()) is None:
            return
        current = connection.execute(select(deliveries).where(deliveries.c.id == row["id"])
                                     .with_for_update()).mappings().one()
        if error and current["state"] == "pending" and current["delivery_generation"] == row["generation"]:
            if job["attempt_count"] >= job["max_attempts"]:
                change_state(connection, current, "unknown", confirmation_due_at=None, last_error_code=error)
            finish(job, error, connection=connection)
        else:
            finish(job, result_ref=result, connection=connection)
