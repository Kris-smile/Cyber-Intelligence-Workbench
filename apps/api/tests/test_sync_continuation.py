from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from ciw import intel_jobs, intel_sources, tasks
from ciw.intel_jobs import source_rows
from ciw.intel_schema import data_sources
from ciw.intel_store import SourceBatch
from ciw.report_schema import workspace_settings
from ciw.schema import audit_events, job_attempts, jobs
from test_intel_store import CVE, START, db, record


def test_partial_sync_resumes_and_preserves_progress_through_rate_limit(db, monkeypatch):
    for module in (intel_jobs, tasks):
        monkeypatch.setattr(module, "engine", lambda: db)
    monkeypatch.setattr(intel_jobs, "PAGE_BUDGET", 2)
    source_filter = data_sources.c.key == "cve_program"
    with db.begin() as c:
        for table in (workspace_settings, audit_events, job_attempts):
            table.create(c)
        c.execute(workspace_settings.insert().values(singleton=True, intel_auto_sync=False))
        c.execute(update(data_sources).values(enabled=False))
        c.execute(update(data_sources).where(source_filter).values(enabled=True, cadence_seconds=3600))
        src = c.execute(select(data_sources).where(source_filter)).mappings().one()
        first = intel_jobs.queue_job(c, src, "fixture:first")

    calls = []
    def fetch(key, cursor, **options):
        assert key == "cve_program" and "cve_page_cache" in options
        position = (cursor or {}).get("position", 0)
        calls.append(position)
        if len(calls) == 2:
            raise intel_sources.SourceError("source_rate_limited", True, 7200)
        complete = position == 2
        return SourceBatch((record(CVE, START),), cursor={"position": position + 1}, complete=complete,
                           coverage={"mode": "official_delta", "coverage_complete": complete})
    monkeypatch.setattr(intel_sources, "fetch_source", fetch)

    def run(id):
        with db.begin() as c:
            c.execute(update(jobs).where(jobs.c.id == id).values(state="dispatched", run_after=datetime.now(UTC)))
        tasks.run_job.run(str(id))
        with db.connect() as c:
            return c.execute(select(jobs).where(jobs.c.id == id)).mappings().one()

    now = datetime.now(UTC)
    attempt = run(first)
    assert attempt["state"] == "retry_wait" and attempt["result_ref"]["pages"] == 1
    assert attempt["run_after"] >= now + timedelta(hours=2)
    with db.connect() as c:
        src = c.execute(select(data_sources).where(source_filter)).mappings().one()
        assert src["cursor"] == {"position": 1} and src["next_due_at"] >= now + timedelta(hours=2)
    attempt = run(first)
    assert attempt["state"] == "succeeded" and attempt["result_ref"]["pages"] == attempt["result_ref"]["records"] == 2
    assert not attempt["result_ref"]["complete"] and attempt["result_ref"]["saved_at"]
    with db.begin() as c:
        src = c.execute(select(data_sources).where(source_filter)).mappings().one()
        assert src["cursor"] == {"position": 2} and src["last_success_at"] is None
        assert now + timedelta(seconds=60) <= src["next_due_at"] <= datetime.now(UTC) + timedelta(seconds=61)
        public = next(row for row in source_rows(c) if row["key"] == "cve_program")
        assert not public["auto_sync_enabled"] and public["next_due_at"] is None
        assert public["latest_job"]["finished_at"] and public["latest_job"]["result_ref"] == attempt["result_ref"]
        c.execute(update(data_sources).where(source_filter).values(next_due_at=now))
    intel_jobs.queue_due_sources()
    with db.begin() as c:
        assert c.execute(select(jobs.c.id)).scalars().all() == [first]
        c.execute(update(workspace_settings).values(intel_auto_sync=True))
    intel_jobs.queue_due_sources()
    intel_jobs.queue_due_sources()
    with db.connect() as c:
        second = c.execute(select(jobs.c.id).where(jobs.c.id != first)).scalar_one()
    assert run(second)["result_ref"]["complete"]
    with db.connect() as c:
        src = c.execute(select(data_sources).where(source_filter)).mappings().one()
        assert src["last_success_at"] and src["next_due_at"] >= now + timedelta(hours=1)
    assert calls == [0, 1, 1, 2]
