"""Source sync scheduling and fenced adapter execution."""

from datetime import UTC, datetime, timedelta
import hashlib
from time import monotonic, sleep
from uuid import uuid4

from sqlalchemy import func, or_, select, true, update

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


def source_status_rows(connection, keys=None):
    latest = select(jobs.c.id, jobs.c.state, jobs.c.last_error_code, jobs.c.result_ref,
                    jobs.c.run_after, jobs.c.finished_at).where(
        jobs.c.kind == INTEL_SYNC, jobs.c.payload["source_key"].astext == data_sources.c.key,
    ).order_by(jobs.c.created_at.desc(), jobs.c.id.desc()).limit(1).lateral()
    query = select(
        data_sources.c.key, data_sources.c.kind, data_sources.c.enabled, data_sources.c.last_success_at,
        data_sources.c.next_due_at, data_sources.c.coverage,
        latest.c.id, latest.c.state, latest.c.last_error_code, latest.c.result_ref, latest.c.run_after, latest.c.finished_at,
    ).select_from(data_sources.outerjoin(latest, true())).order_by(data_sources.c.key)
    if keys is not None:
        query = query.where(data_sources.c.key.in_(keys))
    data = [dict(row) for row in connection.execute(query).mappings()]
    for source in data:
        job = {key: source.pop(key) for key in ("id", "state", "last_error_code", "result_ref", "run_after", "finished_at")}
        source["latest_job"] = job if job["id"] is not None else None
    return data


def source_rows(connection):
    data = source_status_rows(connection, SYNC_KEYS)
    scheduled = collection_enabled(connection)
    for source in data:
        source["auto_sync_enabled"] = scheduled and source["enabled"]
        if not source["auto_sync_enabled"]:
            source["next_due_at"] = None
    return data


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
    totals = dict(job["result_ref"] or {"records": 0, "revisions": 0, "pages": 0, "complete": False})
    cve_page_cache = {}
    last_renewed = monotonic()
    last_request = None

    def heartbeat():
        nonlocal last_renewed
        if monotonic() - last_renewed >= 30:
            with engine().begin() as connection:
                renew_lease(connection, job)
            last_renewed = monotonic()

    remaining_pages = max(1, PAGE_BUDGET - totals["pages"])
    try:
        for page in range(1, remaining_pages + 1):
            with engine().begin() as connection:
                renew_lease(connection, job)
                source = connection.execute(select(data_sources).where(
                    data_sources.c.key == key, data_sources.c.enabled.is_(True),
                )).mappings().one_or_none()
                if source is None:
                    raise SyncUnavailable
                options = {}
                if key == "cve_program":
                    options["cve_page_cache"] = cve_page_cache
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
                if result.get("stale"):
                    totals["stale"] = True
                else:
                    totals["saved_at"] = datetime.now(UTC).isoformat()
                if batch.complete or result.get("stale") or page == remaining_pages:
                    if not batch.complete and not result.get("stale"):
                        connection.execute(update(data_sources).where(data_sources.c.id == source["id"]).values(
                            next_due_at=datetime.now(UTC) + timedelta(minutes=1),
                        ))
                    finish(job, result_ref=totals, connection=connection)
                    return
                # The cursor and the visible job progress must agree, including after a retry.
                connection.execute(update(jobs).where(jobs.c.id == job["id"]).values(result_ref=totals))
    except LostLease:
        return
    except SyncUnavailable:
        finish(job, "source_unavailable", retryable=False)
    except IngestConflict:
        finish(job, "source_cursor_changed")
    except SourceError as exc:
        if exc.retry_after and exc.code == "source_rate_limited":
            with engine().begin() as connection:
                if connection.scalar(select(jobs.c.id).where(*lease_filter(job)).with_for_update()) is None:
                    return
                connection.execute(update(data_sources).where(data_sources.c.key == key).values(
                    next_due_at=func.greatest(data_sources.c.next_due_at, datetime.now(UTC) + timedelta(seconds=exc.retry_after)),
                ))
                finish(job, exc.code, retryable=exc.retryable, retry_after=exc.retry_after, connection=connection)
        else:
            finish(job, exc.code, retryable=exc.retryable, retry_after=exc.retry_after)
    except ValueError:
        finish(job, "source_invalid_data", retryable=False)
