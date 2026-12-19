"""Capture the source state read by a report's generation transaction."""
from datetime import UTC, datetime

from ciw.intel_jobs import source_status_rows


SOURCE_NAMES = {
    "cve_program": "CVE Program", "nvd": "NIST NVD", "osv": "OSV",
    "github_advisory": "GitHub Advisory Database", "cisa_kev": "CISA KEV",
    "epss": "FIRST EPSS", "cnvd": "CNVD", "cnnvd": "CNNVD",
}


def capture_sources(conn):
    sources = []
    for row in source_status_rows(conn):
        job = row["latest_job"] or {}
        last = row["last_success_at"]
        sources.append({"key": row["key"], "coverage": row["coverage"],
                        "last_success_at": last.isoformat() if last else None,
                        "job_id": str(job["id"]) if job else None, "job_state": job.get("state"),
                        "last_error_code": job.get("last_error_code"), "result": job.get("result_ref")})
    return sources


def coverage_lines(sources):
    lines = ["", "## 来源覆盖（生成时）"]
    statuses = {"queued": "已排队", "dispatching": "派发中", "dispatched": "已派发",
                "running": "采集中", "retry_wait": "等待重试", "failed": "采集失败"}
    for source in sources:
        name = SOURCE_NAMES.get(source["key"], source["key"])
        cov = source["coverage"] or {}
        stamp = source["last_success_at"]
        last = datetime.fromisoformat(stamp).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if stamp else "暂无记录"
        if cov.get("mode") == "manual":
            lines.append(f"- {name} · 手动导入 · 最近导入 {last}")
            continue
        result = source["result"] or {}
        state = source["job_state"]
        parts = [name]
        if state in statuses:
            parts.append(statuses[state])
        if source.get("last_error_code") == "source_rate_limited":
            parts.append("上游限流")
        if result.get("stale"):
            parts.append("保留已有版本")
        elif cov.get("coverage_complete") is False:
            parts.append("本轮待续采")
        elif state == "succeeded" and result.get("complete") is True:
            parts.append("本轮已完成")
        parts.append(f"上次完整同步 {last}")
        lines.append("- " + " · ".join(parts))
    return lines if sources else [*lines, "暂无已登记来源。"]
