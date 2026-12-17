"""Generate versioned Chinese reports from locally observed, immutable evidence."""
from datetime import UTC, date, datetime, time, timedelta
from heapq import nsmallest
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import OperationalError

from ciw.ai_model import digest
from ciw.ai_schema import ai_reviews, ai_runs
from ciw.china_api import advisory_query, fields, record, snap
from ciw.config import engine
from ciw.intel_jobs import lease_filter
from ciw.intel_schema import component_watches, data_sources, vulnerabilities, vulnerability_revisions
from ciw.report_schema import report_items, report_revisions, reports, workspace_settings
from ciw.research_schema import research_results, research_tasks
from ciw.schema import audit_events, jobs

REPORT_GENERATE = "report_generate"
ITEMS_PER_EDITION = 20
DAY = timedelta(days=1)


def scheduled_time(day, at, zone):
    """Choose the first valid wall minute after a gap, and the earlier fold."""
    wall = datetime.combine(day, at)
    for offset in range(24 * 60 + 1):
        local = wall + timedelta(minutes=offset)
        utc = local.replace(tzinfo=zone, fold=0).astimezone(UTC)
        if utc.astimezone(zone).replace(tzinfo=None) == local:
            return utc
    raise ValueError("unrepresentable local day")


def next_due(now, at, zone):
    today = now.astimezone(zone).date()
    due = scheduled_time(today, at, zone)
    return due if due > now else scheduled_time(today + DAY, at, zone)


def queue_report(conn, day, zone_name, dedupe, actor=None, request_id=None):
    payload = {"report_date": day.isoformat(), "timezone": zone_name}
    fingerprint = digest(payload)
    job_id = conn.scalar(insert(jobs).values(
        id=uuid4(), kind=REPORT_GENERATE, dedupe_key=dedupe, request_hash=fingerprint,
        requested_by=actor, payload=payload, state="queued",
    ).on_conflict_do_nothing(index_elements=["kind", "dedupe_key"]).returning(jobs.c.id))
    if job_id is None:
        prior = conn.execute(select(jobs.c.id, jobs.c.request_hash).where(
            jobs.c.kind == REPORT_GENERATE, jobs.c.dedupe_key == dedupe)).one()
        if prior.request_hash != fingerprint:
            raise HTTPException(409, "idempotency_conflict")
        return prior.id
    conn.execute(audit_events.insert().values(
        id=uuid4(), actor_user_id=actor, actor_service=None if actor else "scheduler", request_id=request_id,
        action="report.generate", object_type="job", object_id=job_id, safe_details=payload,
    ))
    return job_id


def queue_due_report(now=None):
    now = now or datetime.now(UTC)
    with engine().begin() as conn:
        cfg = conn.execute(select(workspace_settings).where(workspace_settings.c.schedule_enabled,
            workspace_settings.c.next_daily_due_at <= now).with_for_update(skip_locked=True)).mappings().one_or_none()
        if cfg is None:
            return
        zone = ZoneInfo(cfg["timezone"])
        today = now.astimezone(zone).date()
        # A morning schedule covers the preceding completed calendar day.
        due_day = today if scheduled_time(today, cfg["daily_time"], zone) <= now else today - DAY
        day = due_day - DAY
        queue_report(conn, day, cfg["timezone"], f"calendar:{day}:{cfg['timezone']}")
        conn.execute(update(workspace_settings).where(workspace_settings.c.singleton).values(
            next_daily_due_at=next_due(now, cfg["daily_time"], zone)))


def historical_priority(row, watches):
    ranges = [item for item in row.projection.get("affected_ranges", []) if item["component_id"] in watches]
    matched = any(r["status"] == "asserted" and r["parse_status"] == "parsed" for r in ranges)
    unresolved = any(r["status"] != "retracted" and (r["status"] == "disputed" or r["parse_status"] != "parsed")
                     for r in ranges)
    score = row.cvss_score
    known_score = score is not None and not row.projection.get("conflicts", {}).get("cvss")
    listed, unknown = row.kev_status == "listed", row.kev_status == "unknown"
    if row.lifecycle_status == "rejected":
        return "pending"
    if matched and (listed or (known_score and score >= 9)):
        return "P1"
    if (matched and (unknown or not known_score)) or (unresolved and (listed or unknown or not known_score or score >= 7)):
        return "pending"
    if listed or (matched and score >= 7):
        return "P2"
    return "pending" if unknown else "P3"


def international_items(conn, start, end, watches):
    revision = vulnerability_revisions.c
    observed = select(revision.id, revision.vulnerability_id, revision.revision_no, revision.title,
        revision.cvss_score, revision.lifecycle_status, revision.kev_status, revision.projection, vulnerabilities.c.cve_id,
    ).join(vulnerabilities, vulnerabilities.c.id == revision.vulnerability_id).where(
        revision.effective_at >= start, revision.effective_at < end,
    ).distinct(revision.vulnerability_id).order_by(revision.vulnerability_id, revision.revision_no.desc()).subquery()
    total = conn.scalar(select(func.count()).select_from(observed))
    ranks = {"P1": 0, "P2": 1, "pending": 2, "P3": 3}
    candidates = ((historical_priority(row, watches), row) for row in conn.execute(select(observed)))
    top = nsmallest(ITEMS_PER_EDITION, candidates, key=lambda x: (ranks[x[0]], x[1].cve_id))
    items = []
    for priority, row in top:
        items.append({"vulnerability_id": row.vulnerability_id, "vulnerability_revision_id": row.id,
                      "china_snapshot_id": None, "priority": priority, "reason": {
                          "identifier": row.cve_id, "title": row.title, "revision_no": row.revision_no,
                          "priority": priority, "kev_status": row.kev_status,
                          "cvss_score": float(row.cvss_score) if row.cvss_score is not None else None}})
    return total, items


def china_items(conn, start, end):
    # Late, older observations are retained by the importer, excluded from the daily projection.
    observations = advisory_query.join(audit_events, audit_events.c.object_id == fields.snapshot_id).where(
        audit_events.c.action == "advisory.imported", audit_events.c.safe_details["stale"].as_boolean().is_(False),
        snap.fetched_at >= start, snap.fetched_at < end,
    ).distinct(record.id).order_by(record.id, snap.fetched_at.desc(), snap.upstream_updated_at.desc().nulls_last(),
                                   snap.id.desc()).subquery()
    total = conn.scalar(select(func.count()).select_from(observations))
    items = []
    for row in conn.execute(select(observations).order_by(observations.c.native_id).limit(ITEMS_PER_EDITION)):
        items.append({"vulnerability_id": None, "vulnerability_revision_id": None,
                      "china_snapshot_id": row.snapshot_id, "priority": None, "reason": {
                          "identifier": row.native_id, "title": row.title, "source_key": row.source_key,
                          "source_url": row.canonical_url, "cve_id": row.cve_id}})
    return total, items


def reviewed_findings(conn, items):
    identifiers = {item["vulnerability_revision_id"]: item["reason"]["identifier"] for item in items}
    latest = select(ai_reviews.c.id).where(ai_reviews.c.ai_run_id == ai_runs.c.id).order_by(
        ai_reviews.c.created_at.desc(), ai_reviews.c.id.desc()).limit(1).correlate(ai_runs)
    query = select(ai_runs.c.id, ai_runs.c.vulnerability_revision_id, ai_runs.c.output,
                   ai_reviews.c.id.label("review_id")).select_from(ai_runs.join(ai_reviews)).where(
        ai_runs.c.vulnerability_revision_id.in_(identifiers), ai_runs.c.output.is_not(None),
        ai_reviews.c.id == latest.scalar_subquery(), ai_reviews.c.decision == "accepted",
    ).distinct(ai_runs.c.vulnerability_revision_id).order_by(ai_runs.c.vulnerability_revision_id,
        ai_reviews.c.created_at.desc(), ai_reviews.c.id.desc())
    return [{"cve_id": identifiers[row.vulnerability_revision_id], "run_id": str(row.id),
             "review_id": str(row.review_id), "summary": row.output["summary"]} for row in conn.execute(query)]


def verification_findings(conn, start, end):
    result = research_results.c
    correction = research_results.alias("correction")
    # Use the evidence available by the close of this local reporting day.
    query = select(result.id, result.research_task_id, result.method_kind, result.outcome, vulnerabilities.c.cve_id,
                   func.count().over().label("total")).select_from(research_results.join(
        research_tasks, result.research_task_id == research_tasks.c.id).join(vulnerabilities)).where(
        result.created_at >= start, result.created_at < end,
        ~select(1).where(correction.c.supersedes_id == result.id, correction.c.created_at < end).exists(),
    ).order_by(result.created_at.desc(), result.id).limit(ITEMS_PER_EDITION)
    rows = list(conn.execute(query))
    return (rows[0].total if rows else 0), [
        {"result_id": str(row.id), "task_id": str(row.research_task_id), "cve_id": row.cve_id,
         "method": row.method_kind, "outcome": row.outcome} for row in rows
    ]


def compose(conn, day, zone_name, start, end):
    watches = sorted(str(value) for value in conn.scalars(select(component_watches.c.component_id).where(component_watches.c.enabled)))
    international_count, international = international_items(conn, start, end, set(watches))
    china_count, china = china_items(conn, start, end)
    coverage = [{"key": r.key, "coverage": r.coverage, "last_success_at": r.last_success_at.isoformat() if r.last_success_at else None}
                for r in conn.execute(select(data_sources.c.key, data_sources.c.coverage, data_sources.c.last_success_at)
                                      .order_by(data_sources.c.key))]
    findings = reviewed_findings(conn, international)
    verification_count, verifications = verification_findings(conn, start, end)
    manifest = {"template_version": "zh-local-2", "reviewed_analyses": findings,
                "verification_count": verification_count, "verifications": verifications, "priority_version": "watch-kev-cvss-1",
                "international_count": international_count, "china_count": china_count,
                "edition_limit": ITEMS_PER_EDITION, "watched_component_ids": watches, "sources": coverage}
    lines = [f"# {day} 漏洞情报日报", f"统计时区：{zone_name}。按本地修订或采集时间统计。",
             f"国际版观察到 {international_count} 条 CVE，中国版观察到 {china_count} 条公告。两版分别去重。"]
    for heading, items, total in (("国际版", international, international_count), ("中国版", china, china_count)):
        lines.extend(["", f"## {heading}"])
        if not items:
            lines.append("该日窗暂无本地观察记录。")
        if len(items) < total:
            lines.append(f"本节列出 {len(items)} 条，共 {total} 条。")
        for item in items:
            reason = item["reason"]
            title = " ".join((reason["title"] or "来源未提供标题").split())[:240]
            priority = item["priority"]
            prefix = ("待确认" if priority == "pending" else priority) if priority else reason["source_key"].upper()
            lines.append(f"- {reason['identifier']}（{prefix}） {title}")
    if findings:
        lines.extend(["", "## 入选修订已采纳的 AI 研判（生成时）"])
        lines.extend(f"- {item['cve_id']}：{item['summary']}" for item in findings)
    if verifications:
        methods = {"patch": "补丁核查", "configuration": "配置核查", "inventory": "资产清单核查"}
        outcomes = {"confirmed": "已确认", "inconclusive": "待确认", "failed": "未通过"}
        lines.extend(["", "## 当日登记的验证结果", f"列出 {len(verifications)} 条，共 {verification_count} 条。"])
        lines.extend(f"- {item['cve_id']}：{methods[item['method']]}，{outcomes[item['outcome']]}。"
                     for item in verifications)
    lines.extend(["", "## 来源覆盖（生成时）"])
    lines.extend(f"- {s['key']}：最近成功采集 {s['last_success_at'] or '暂无记录'}" for s in coverage)
    if not coverage:
        lines.append("暂无已登记来源。")
    return "\n".join(lines), manifest, international + china


def store_revision(conn, report, actor, body, manifest, items, ai_run_id=None):
    number = conn.scalar(select(func.max(report_revisions.c.revision_no)).where(
        report_revisions.c.report_id == report["id"])) or 0
    revision_id = uuid4()
    conn.execute(report_revisions.insert().values(
        id=revision_id, report_id=report["id"], revision_no=number + 1, body_markdown=body,
        input_manifest=manifest, generated_by=actor, ai_run_id=ai_run_id))
    if items:
        conn.execute(report_items.insert(), [{**item, "id": uuid4(), "report_revision_id": revision_id, "rank": i}
                                              for i, item in enumerate(items, start=1)])
    conn.execute(update(reports).where(reports.c.id == report["id"]).values(
        current_draft_id=revision_id, lock_version=reports.c.lock_version + 1, updated_at=func.now()))
    return revision_id


def generate_report(job, finish):
    day = date.fromisoformat(job["payload"]["report_date"])
    zone_name = job["payload"]["timezone"]
    zone = ZoneInfo(zone_name)
    start = scheduled_time(day, time.min, zone)
    end = scheduled_time(day + DAY, time.min, zone)
    try:
        with engine().connect().execution_options(isolation_level="REPEATABLE READ") as db, db.begin():
            if db.scalar(select(jobs.c.id).where(*lease_filter(job)).with_for_update()) is None:
                return
            db.execute(insert(reports).values(id=uuid4(), report_date=day, timezone=zone_name,
                window_start=start, window_end=end).on_conflict_do_nothing(index_elements=["report_date"]))
            report = db.execute(select(reports).where(reports.c.report_date == day).with_for_update()).mappings().one()
            if report["timezone"] != zone_name:
                finish(job, "report_timezone_conflict", retryable=False, connection=db)
                return
            body, manifest, items = compose(db, day, zone_name, start, end)
            revision_id = store_revision(db, report, job["requested_by"], body, manifest, items)
            finish(job, result_ref={"report_id": str(report["id"]), "revision_id": str(revision_id)}, connection=db)
    except OperationalError:
        finish(job, "database_unavailable")
