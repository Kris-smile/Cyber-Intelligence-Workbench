"""Source sync scheduling and fenced adapter execution."""

from datetime import UTC, datetime, timedelta
import hashlib
from time import monotonic, sleep
from uuid import uuid4

from sqlalchemy import func, or_, select, update

from ciw.config import engine, settings
from ciw.intel_schema import data_sources, vulnerabilities
from ciw.intel_sources import EPSS_PAGE_SIZE, SOURCES, SourceError
from ciw.intel_store import IngestConflict, ingest_batch
from ciw.report_schema import workspace_settings
from ciw.schema import audit_events, jobs

INTEL_SYNC = "intel_sync"
SYNC_KEYS = tuple(SOURCES)
ACTIVE = ("queued", "dispatching", "dispatched", "running", "retry_wait")
PAGE_BUDGET = 12
PAGE_LEASE = timedelta(minutes=3)


class SyncUnavailable(ValueError):
    pass


class SyncInProgress(ValueError):
    pass


class LostLease(Exception):
    pass


def queue_job(connection, source, dedupe_key, *, actor=None, request_id=None):
    source_key = source["key"]
    previous = connection.scalar(select(jobs.c.id).where(
        jobs.c.kind == INTEL_SYNC, jobs.c.dedupe_key == dedupe_key,
    ))
    if previous is not None:
        return previous
    if not source["enabled"]:
        raise SyncUnavailable
    active = connection.scalar(select(jobs.c.id).where(
        jobs.c.kind == INTEL_SYNC, jobs.c.payload["source_key"].astext == source_key, jobs.c.state.in_(ACTIVE),
    ).limit(1))
    if active is not None:
        raise SyncInProgress
    job_id = uuid4()
    now = datetime.now(UTC)
    connection.execute(jobs.insert().values(
        id=job_id, kind=INTEL_SYNC, dedupe_key=dedupe_key, payload={"source_key": source_key},
        requested_by=actor, state="queued", run_after=now,
    ))
    connection.execute(update(data_sources).where(data_sources.c.id == source["id"]).values(
        next_due_at=now + timedelta(seconds=source["cadence_seconds"]), updated_at=now,
    ))
    connection.execute(audit_events.insert().values(
        id=uuid4(), actor_user_id=actor, actor_service="scheduler" if actor is None else None,
        request_id=request_id, action="intel.sync", object_type="source", object_id=source["id"],
        safe_details={"job_id": str(job_id)},
    ))
    return job_id


def submit_sync(source_key, actor, key, request_id):
    if source_key not in SYNC_KEYS:
        raise SyncUnavailable
    dedupe = hashlib.sha256(f"{source_key}:{actor}:{key}".encode()).hexdigest()
    with engine().begin() as connection:
        source = connection.execute(select(data_sources).where(
            data_sources.c.key == source_key,
        ).with_for_update()).mappings().one_or_none()
        if source is None:
            raise SyncUnavailable
        return queue_job(connection, source, f"manual:{dedupe}", actor=actor, request_id=request_id)


def collection_enabled(connection):
    override = connection.scalar(select(workspace_settings.c.intel_auto_sync))
    return settings().intel_auto_sync if override is None else override


def queue_due_sources():
    now = datetime.now(UTC)
    with engine().begin() as connection:
        if not collection_enabled(connection):
            return
        sources = connection.execute(select(data_sources).where(
            data_sources.c.enabled.is_(True), data_sources.c.key.in_(SYNC_KEYS),
            or_(data_sources.c.next_due_at.is_(None), data_sources.c.next_due_at <= now),
        ).order_by(data_sources.c.key).with_for_update(skip_locked=True)).mappings().all()
        for source in sources:
            due = source["next_due_at"] or now
            try:
                queue_job(connection, source, f"schedule:{source['key']}:{due.isoformat()}")
            except SyncInProgress:
                continue


def lease_filter(job):
    return (
        jobs.c.id == job["id"], jobs.c.state == "running", jobs.c.lease_token == job["lease_token"],
        jobs.c.lease_until > func.clock_timestamp(),
    )


def renew_lease(connection, job):
    renewed = connection.execute(update(jobs).where(*lease_filter(job)).values(
        lease_until=func.clock_timestamp() + PAGE_LEASE,
    )).rowcount
    if not renewed:
        raise LostLease


def synchronize(job, finish):
    from ciw.intel_sources import fetch_source

    key = job["payload"]["source_key"]
    if key not in SYNC_KEYS:
        finish(job, "invalid_source", retryable=False)
        return
    totals = {"records": 0, "revisions": 0, "pages": 0, "complete": False}
    last_renewed = monotonic()
    last_request = None

    def heartbeat():
        nonlocal last_renewed
        if monotonic() - last_renewed >= 30:
            with engine().begin() as connection:
                renew_lease(connection, job)
            last_renewed = monotonic()

    try:
        for _ in range(PAGE_BUDGET):
            with engine().begin() as connection:
                renew_lease(connection, job)
                source = connection.execute(select(data_sources).where(
                    data_sources.c.key == key, data_sources.c.enabled.is_(True),
                )).mappings().one_or_none()
                if source is None:
                    raise SyncUnavailable
                options = {}
                if key == "epss":
                    after = (source["cursor"] or {}).get("after", "")
                    cve_id = vulnerabilities.c.cve_id
                    options["inventory"] = tuple(connection.scalars(
                        select(cve_id).where(cve_id > after).order_by(cve_id).limit(EPSS_PAGE_SIZE + 1)
                    ))
            last_renewed = monotonic()
            # Respect the public NVD allowance (5 requests per rolling 30 seconds).
            if key == "nvd" and last_request is not None:
                sleep(max(0, 6.1 - (monotonic() - last_request)))
            last_request = monotonic()
            batch = fetch_source(key, source["cursor"], heartbeat=heartbeat, **options)
            with engine().begin() as connection:
                active = connection.scalar(select(jobs.c.id).where(*lease_filter(job)).with_for_update())
                if active is None:
                    raise LostLease
                result = ingest_batch(
                    connection, key, batch, expected_cursor_version=source["cursor_version"],
                )
                totals["records"] += result["records"]
                totals["revisions"] += result["revisions"]
                totals["pages"] += 1
                totals["complete"] = batch.complete and not result.get("stale")
                if totals["complete"] or result.get("stale") or totals["pages"] == PAGE_BUDGET:
                    if not batch.complete and key in {"nvd", "epss", "osv"}:
                        connection.execute(update(data_sources).where(data_sources.c.id == source["id"]).values(
                            next_due_at=datetime.now(UTC) + timedelta(minutes=1),
                        ))
                    finish(job, result_ref=totals, connection=connection)
                    return
    except LostLease:
        return
    except SyncUnavailable:
        finish(job, "source_unavailable", retryable=False)
    except IngestConflict:
        finish(job, "source_cursor_changed")
    except SourceError as exc:
        finish(job, exc.code, retryable=exc.retryable, retry_after=exc.retry_after)
    except ValueError:
        finish(job, "source_invalid_data", retryable=False)
