import hashlib
import random
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from celery import Celery
from sqlalchemy import and_, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import OperationalError

from ciw.ai_jobs import AI_ANALYSIS, call_in_flight, execute_analysis
from ciw.intel_jobs import INTEL_SYNC, synchronize
from ciw.notification_jobs import NOTIFY, execute_delivery
from ciw.report_jobs import REPORT_GENERATE, generate_report

from ciw.config import engine, settings
from ciw.schema import audit_events, job_attempts, jobs

SYNTHETIC = "synthetic"
celery_app = Celery("ciw")
celery_app.conf.update(
    task_serializer="json", accept_content=["json"], task_ignore_result=True,
    task_acks_late=True, task_reject_on_worker_lost=True, broker_connection_retry_on_startup=True,
    task_default_queue="internal", task_publish_retry=False,
)


def configure_broker():
    celery_app.conf.broker_url = settings().broker_url


def submit(user_id, key: str, mode: str, request_id: str):
    fingerprint = hashlib.sha256(mode.encode()).hexdigest()
    dedupe_key = f"{user_id}:{key}"
    with engine().begin() as connection:
        job_id = connection.execute(
            insert(jobs).values(id=uuid4(), kind=SYNTHETIC, dedupe_key=dedupe_key,
                                request_hash=fingerprint, payload={"mode": mode},
                                requested_by=user_id, state="queued")
            .on_conflict_do_nothing(index_elements=["kind", "dedupe_key"]).returning(jobs.c.id)
        ).scalar_one_or_none()
        if job_id is None:
            previous = connection.execute(
                select(jobs.c.id, jobs.c.request_hash)
                .where(jobs.c.kind == SYNTHETIC, jobs.c.dedupe_key == dedupe_key)
            ).one()
            return previous.id if previous.request_hash == fingerprint else None
        connection.execute(audit_events.insert().values(
            id=uuid4(), actor_user_id=user_id, request_id=request_id, action="synthetic.submit",
            object_type="job", object_id=job_id, safe_details={"mode": mode},
        ))
        return job_id


def close_attempt(connection, job_id, attempt_no, now, outcome, error=None):
    connection.execute(update(job_attempts).where(
        job_attempts.c.job_id == job_id, job_attempts.c.attempt_no == attempt_no,
        job_attempts.c.ended_at.is_(None),
    ).values(ended_at=now, outcome=outcome, error_code=error))


def recover_expired(connection, now):
    rows = connection.execute(
        select(jobs).where(jobs.c.state == "running", jobs.c.lease_until <= now)
        .limit(50).with_for_update(skip_locked=True)
    ).mappings()
    for row in rows:
        uncertain = row["kind"] == AI_ANALYSIS and call_in_flight(connection, row["id"])
        code = "model_result_unknown" if uncertain else "lease_expired"
        close_attempt(connection, row["id"], row["attempt_count"], now, "expired", code)
        connection.execute(update(jobs).where(jobs.c.id == row["id"]).values(
            **failure_values(now, row["attempt_count"], row["max_attempts"], code, retryable=not uncertain),
        ))


def claim_dispatch():
    now = datetime.now(UTC)
    token = uuid4()
    with engine().begin() as connection:
        recover_expired(connection, now)
        row = connection.execute(
            select(jobs.c.id).where(or_(
                and_(jobs.c.state.in_(("queued", "retry_wait")), jobs.c.run_after <= now),
                and_(jobs.c.state.in_(("dispatching", "dispatched")), jobs.c.dispatch_until <= now),
            )).order_by(jobs.c.run_after, jobs.c.id).limit(1).with_for_update(skip_locked=True)
        ).first()
        if row is None:
            return None
        connection.execute(update(jobs).where(jobs.c.id == row.id).values(
            state="dispatching", dispatch_token=token, dispatch_until=now + timedelta(seconds=10),
            updated_at=now,
        ))
        return row.id, token


def dispatch_one():
    claimed = claim_dispatch()
    if claimed is None:
        return False
    job_id, token = claimed
    celery_app.send_task("ciw.run_job", args=[str(job_id)])
    now = datetime.now(UTC)
    with engine().begin() as connection:
        connection.execute(update(jobs).where(
            jobs.c.id == job_id, jobs.c.state == "dispatching", jobs.c.dispatch_token == token,
        ).values(state="dispatched", dispatch_until=now + timedelta(seconds=30), updated_at=now))
    return True


def start_attempt(job_id, worker):
    now = datetime.now(UTC)
    lease = uuid4()
    with engine().begin() as connection:
        row = connection.execute(update(jobs).where(
            jobs.c.id == job_id, jobs.c.state.in_(("dispatching", "dispatched")),
            jobs.c.run_after <= now, jobs.c.attempt_count < jobs.c.max_attempts,
        ).values(
            state="running", lease_token=lease, lease_until=now + timedelta(seconds=20),
            attempt_count=jobs.c.attempt_count + 1, dispatch_token=None, dispatch_until=None,
            updated_at=now,
        ).returning(jobs)).mappings().one_or_none()
        if row is None:
            return None
        connection.execute(job_attempts.insert().values(
            id=uuid4(), job_id=job_id, attempt_no=row["attempt_count"], worker_id=worker[:128],
        ))
        return row


def failure_values(now, attempt, maximum, error, *, retryable=True, retry_after=None):
    retry = retryable and attempt < maximum
    return {
        "state": "retry_wait" if retry else "failed",
        "run_after": now + timedelta(seconds=max(2 ** attempt + random.random(), retry_after or 0)) if retry else now,
        "last_error_code": error,
        "finished_at": None if retry else now,
        "lease_until": None,
        "lease_token": None,
        "updated_at": now,
    }


def finish_attempt(row, error=None, *, retryable=True, retry_after=None, result_ref=None, connection=None):
    if connection is None:
        with engine().begin() as transaction:
            return finish_attempt(row, error, retryable=retryable, retry_after=retry_after,
                                  result_ref=result_ref, connection=transaction)
    now = datetime.now(UTC)
    if error:
        values = failure_values(now, row["attempt_count"], row["max_attempts"], error, retryable=retryable, retry_after=retry_after)
    else:
        values = {
            "state": "succeeded", "result_ref": result_ref, "finished_at": now,
            "lease_until": None, "lease_token": None, "last_error_code": None, "updated_at": now,
        }
    statement = update(jobs).where(
        jobs.c.id == row["id"], jobs.c.state == "running", jobs.c.lease_token == row["lease_token"],
    )
    if error or result_ref is None or row["kind"] == SYNTHETIC:
        statement = statement.where(jobs.c.lease_until > now)
    if connection.execute(statement.values(**values)).rowcount:
        close_attempt(connection, row["id"], row["attempt_count"], now, values["state"], error)


@celery_app.task(bind=True, name="ciw.run_job")
def run_job(task, job_id):
    row = start_attempt(UUID(job_id), task.request.hostname or "unknown")
    if row is None:
        return
    if row["kind"] == AI_ANALYSIS:
        execute_analysis(row, finish_attempt)
        return
    if row["kind"] == REPORT_GENERATE:
        generate_report(row, finish_attempt)
        return
    if row["kind"] == NOTIFY:
        execute_delivery(row, finish_attempt)
        return
    if row["kind"] == INTEL_SYNC:
        try:
            synchronize(row, finish_attempt)
        except OperationalError:
            finish_attempt(row, "database_unavailable")
        return
    if row["kind"] != SYNTHETIC:
        finish_attempt(row, "unsupported_job", retryable=False)
        return
    mode = row["payload"]["mode"]
    if mode == "expire_once" and row["attempt_count"] == 1:
        return
    if mode == "retry_once" and row["attempt_count"] == 1:
        finish_attempt(row, "synthetic_retry")
        return
    finish_attempt(row, result_ref={"synthetic": True})
