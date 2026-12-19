"""Markdown edition of the rolling, locally observed vulnerability brief."""
from datetime import UTC, date, datetime
import errno
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select

from ciw.config import engine
from ciw.intel_api import Limit, PageNumber, expensive
from ciw.report_coverage import capture_sources, coverage_lines
from ciw.report_schema import workspace_settings
from ciw.research_digest import digest
from ciw.research_export import DISCLOSURE, PLATFORM_NAMES, literal, public_url, stamp

router = APIRouter(prefix="/api/v1", dependencies=[Depends(expensive)])
EDITION_LIMIT = 15


def format_digest(brief):
    items = brief["items"]
    def disclosed(item, kind):
        return any(o["kind"] == kind and o["status"] == "public" for o in item["observations"])
    high = sum(1 for row in items if not row.get("score_conflicted") and row.get("cvss_score") is not None
               and row["cvss_score"] >= 7)
    lines = ["# 每日漏洞研究速览", "",
             f"本地观察窗口（UTC）：{stamp(brief['window_start'])} 至 {stamp(brief['window_end'])}。",
             f"窗口内共 {brief['total']} 条去重记录，本期选取 {len(items)} 条。",
             f"入选条目：CVSS ≥ 7 共 {high} 条，KEV 收录 {sum(r['kev_status'] == 'listed' for r in items)} 条，"
             f"有来源明确称 PoC 已公开 {sum(disclosed(r, 'poc') for r in items)} 条，"
             f"EXP 已公开 {sum(disclosed(r, 'exp') for r in items)} 条。"]
    if brief.get("recent_only"):
        lines.append("本期只选取上游时间也在窗口内的公告。上游时间取自来源修订记录，可能晚于最初披露日期。")
    if brief.get("published_only"):
        lines.append("本期仅收录有来源日期支持在窗口内首次披露的记录。")
    if not items:
        lines.append("本地来源在本窗口内没有可汇总的公告观察。")
    changes = {"first_seen": "首次观察", "advisory_update": "公告更新", "disclosure_review": "披露核查", "disclosure_change": "披露声明变化"}
    for item in items:
        cve = item["cve_id"] or item["identifier"]
        lines.extend(["", f"## {literal(item['identifier'])} · {literal(item['title'] or '来源未提供标题')}", "",
                      "、".join(changes.get(s, literal(s)) for s in item["changes"]),
                      f"- 来源披露日期 {literal(item.get('published_at'))}",
                      f"- 来源更新时间 {stamp(item['upstream_updated_at'])} · 本地观察 {stamp(item['observed_at'])}",
                      f"- CVSS {item['cvss_score'] if item['cvss_score'] is not None else '未知'}"
                      + ("（来源分歧）" if item.get("score_conflicted") else "")
                      + " · KEV " + {"listed":"已收录", "absent":"目录未收录"}.get(item["kev_status"], "未知")])
        if item.get("impact_summary"):
            lines.append("- 所选 CVSS 的系统影响维度：" + item["impact_summary"])
        for kind, label in (("poc", "PoC"), ("exp", "EXP"), ("unknown", "类型未明确")):
            observations = [o for o in item["observations"] if o["kind"] == kind]
            if kind == "unknown" and not observations:
                continue
            states = sorted({DISCLOSURE.get(o["status"], "未知") + "（" + literal(o["source_key"]) + "）" for o in observations})
            platforms = sorted({PLATFORM_NAMES[p] for o in observations for p in o.get("reference_platforms", [])})
            statement = "、".join(states) if states else "未知"
            if platforms:
                statement += " · 公告引用的平台：" + "、".join(platforms)
            lines.append(f"- {label}：" + statement)
        for component in item["components"]:
            lines.append(f"- 组件 {literal(component['namespace'])} / {literal(component['name'])} · "
                         f"{literal(component['raw_range'])}" + ("（声明有分歧）" if component["status"] == "disputed" else ""))
        url = public_url(item["source_key"], item["external_key"], cve, item.get("source_url"))
        source = literal(item["source_key"])
        lines.append(f"- 来源：[{source}](<{url}>)" if url else f"- 来源：{source}")
        lines.append(f"- 证据快照：`{item['snapshot_id']}`")
    return "\n".join(lines) + "\n"


def make_edition(conn, hours, end, *, recent_only=True, published_only=False):
    brief = digest(conn, hours, 1, EDITION_LIMIT, end, recent_only=recent_only, published_only=published_only)
    return format_digest(brief) + "\n".join(coverage_lines(capture_sources(conn))) + "\n"


@router.get("/research-digest.md")
def download_digest(hours: Literal["48", "72"] = "48", recent_only: bool = True, published_only: bool = False):
    now = datetime.now(UTC)
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        body = make_edition(conn, int(hours), now, recent_only=recent_only, published_only=published_only)
    return Response(body, media_type="text/markdown", headers={
        "Content-Disposition": f'attachment; filename="ciw-digest-{now:%Y-%m-%d}-{hours}h.md"',
        "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
    })


def archive_directory():
    directory = os.getenv("CIW_DIGEST_ARCHIVE_DIR")
    if not directory:
        raise HTTPException(503, "digest_archive_unavailable")
    return Path(directory)


@router.get("/research-digest/archives")
def list_archives(day: date | None = Query(None, alias="date"), number: PageNumber = None, limit: Limit = 25):
    directory = archive_directory()
    dates = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(entry.name) != 13 or not entry.name.endswith(".md") or not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    stored_day = date.fromisoformat(entry.name[:-3])
                except ValueError:
                    continue
                if stored_day.isoformat() == entry.name[:-3] and (day is None or day == stored_day):
                    dates.append(stored_day)
    except OSError as exc:
        raise HTTPException(503, "digest_archive_unavailable") from exc
    dates.sort(reverse=True)
    total = len(dates)
    pages = (total + limit - 1) // limit
    page = min(number or 1, max(pages, 1))
    start = (page - 1) * limit
    return {"data": dates[start:start + limit],
            "pagination": {"page": page, "total": total, "total_pages": pages, "page_size": limit}}


@router.get("/research-digest/archives/{day}.md")
def archived_digest(day: date):
    directory = archive_directory()
    filename = day.isoformat() + ".md"
    try:
        # Only read regular files in the archive. Avoid following symlinks or blocking on a FIFO.
        with open(directory / filename, "rb", opener=lambda path, flags: os.open(
            path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as entry:
            if not stat.S_ISREG(os.fstat(entry.fileno()).st_mode):
                raise HTTPException(404, "digest_archive_not_found")
            body = entry.read()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ELOOP, errno.EISDIR) and directory.is_dir():
            raise HTTPException(404, "digest_archive_not_found") from exc
        raise HTTPException(503, "digest_archive_unavailable") from exc
    return Response(body, media_type="text/markdown", headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
    })


def archive_due(now=None):
    directory = os.getenv("CIW_DIGEST_ARCHIVE_DIR")
    if not directory:
        return
    now = now or datetime.now(UTC)
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        cfg = conn.execute(select(workspace_settings)).mappings().one()
        if not cfg["schedule_enabled"]:
            return
        zone = ZoneInfo(cfg["timezone"])
        local = now.astimezone(zone)
        if local.time() < cfg["daily_time"]:
            return
        path = Path(directory) / (local.date().isoformat() + ".md")
        if path.exists():
            return
        path.parent.mkdir(exist_ok=True, parents=True)
        body = make_edition(conn, 48, now)
    # First successful writer wins. A reader never sees a partly written archive.
    tmp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as output:
            tmp = Path(output.name)
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)
