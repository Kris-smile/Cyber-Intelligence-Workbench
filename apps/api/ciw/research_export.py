"""Export the current source assessment and local verification history for one CVE."""
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from html import escape
import json
import re
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select

from ciw.china_api import advisory_query, attach_report_evidence, current_query, include_evidence, record, snap
from ciw.china_import import NATIVE_IDS, official_article
from ciw.config import engine
from ciw.impact import impact_dimensions
from ciw.disclosure import advisory_snapshot_pairs, advisory_url, attach_disclosure
from ciw.disclosure_review import REVIEW_SOURCES
from ciw.intel_api import CVE_PATTERN, expensive, one
from ciw.intel_schema import (
    affected_ranges, components, data_sources, intelligence_claims, source_records,
    source_snapshots, vulnerabilities, vulnerability_revisions,
)
from ciw.inventory_rules import rule_for
from ciw.native_observations import native_observations
from ciw.public_poc import report_identifiers
from ciw.research_schema import research_results, research_tasks

router = APIRouter()
DISPLAY_LIMIT = 100
DISCLOSURE = {"public": "已公开", "reported": "来源提及", "withdrawn": "已撤回", "unknown": "未知"}
PLATFORM_NAMES = {"github": "GitHub", "exploit_db": "Exploit-DB"}
METHOD = {"inventory": "资产清单核查", "patch": "补丁核查", "configuration": "配置核查"}
OUTCOME = {"confirmed": "已确认", "failed": "未通过", "inconclusive": "证据不足"}
FIELDS = {"title": "标题", "description": "摘要", "lifecycle_status": "生命周期", "published_at": "发布日期",
          "cvss": "CVSS", "kev_status": "KEV", "epss": "EPSS"}


@dataclass
class ReportBasis:
    snapshot_ids: set[UUID] = field(default_factory=set)
    review_ids: set[UUID] = field(default_factory=set)


BasisParam = Annotated[str | None, Query(pattern="^[0-9a-f]{64}$", max_length=64)]
# Each generation time occupies a dedicated line element. Source text cannot supply a timestamp slot.
GENERATED_AT = object()


def literal(value):
    """Keep analyst and advisory text readable as a single inert line in Markdown."""
    if value is None:
        return "未知"
    clean = " ".join(str(value).split())
    clean = re.sub(r"(?i)(?:[a-z][a-z0-9+.-]*://|www\.)\S+", "〔链接省略〕", clean)
    return re.sub(r"([\\`*_[\]#!|~])", r"\\\1", escape(clean, quote=False)) or "未知"


def stamp(value):
    return value.astimezone(UTC).isoformat(timespec="seconds") if value else "未知"


def public_url(source, key, cve, url):
    standard = advisory_url(source, key)
    if standard:
        return standard
    if source in NATIVE_IDS and NATIVE_IDS[source].fullmatch(key) and isinstance(url, str):
        return url if official_article(source, url, key) else None
    if source == "osv" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,149}", key):
        return f"https://osv.dev/vulnerability/{key}"
    if key == cve and re.fullmatch(CVE_PATTERN, cve):
        if source == "nvd":
            return f"https://nvd.nist.gov/vuln/detail/{cve}"
        if source == "cisa_kev":
            return f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}"
    return None


def cited_claims(conn, projection):
    selected = projection.get("fields", {})
    conflicts = projection.get("conflicts", {})
    fields = {UUID(claim): field for field, claim in selected.items()}
    for field, others in conflicts.items():
        if field in FIELDS:
            fields.update({UUID(claim): field for claim in others})
    tables = intelligence_claims.join(source_snapshots).join(source_records,
        source_records.c.id == source_snapshots.c.record_id).join(data_sources)
    query = select(intelligence_claims.c.id, data_sources.c.key, source_records.c.external_key,
                   source_snapshots.c.id.label("snapshot_id"), source_snapshots.c.fetched_at,
                   source_snapshots.c.response_meta["canonical_url"].astext.label("snapshot_url"),
                   intelligence_claims.c.evidence_locator).select_from(tables).where(
        intelligence_claims.c.id.in_(fields)).order_by(data_sources.c.key, source_records.c.external_key,
        intelligence_claims.c.field, intelligence_claims.c.id).limit(DISPLAY_LIMIT + 1)
    return fields, list(conn.execute(query))


def verification_lines(conn, target):
    task, result = research_tasks.c, research_results.c
    query = select(research_tasks).where(task.vulnerability_id == target).order_by(task.updated_at.desc(), task.id)
    tasks = list(conn.execute(query.limit(DISPLAY_LIMIT + 1)).mappings())
    if not tasks:
        return ["尚未登记本地核查任务。"]
    lines = []
    if len(tasks) > DISPLAY_LIMIT:
        lines.append(f"列出最近更新的 {DISPLAY_LIMIT} 个核查任务。")
    ids = [t["id"] for t in tasks[:DISPLAY_LIMIT]]
    correction = research_results.alias("correction")
    # Include the latest observations across the exported tasks and always identify replaced conclusions.
    results = conn.execute(select(research_results, correction.c.id.label("corrected_by"))
        .select_from(research_results.outerjoin(correction, correction.c.supersedes_id == result.id))
        .where(result.research_task_id.in_(ids))
        .order_by(result.created_at.desc(), result.id).limit(DISPLAY_LIMIT + 1)).mappings().all()
    by_task = {}
    for r in results[:DISPLAY_LIMIT]:
        by_task.setdefault(r["research_task_id"], []).append(r)
    if len(results) > DISPLAY_LIMIT:
        lines.append(f"下列任务共展示最近登记的 {DISPLAY_LIMIT} 条观察。")
    for t in tasks[:DISPLAY_LIMIT]:
        lines.extend(["", f"### {literal(t['title'])}", "",
                      f"任务 `{t['id']}` · 目标：{literal(t['objective'])}"])
        observations = by_task.get(t["id"], [])
        if not observations:
            lines.append("本次导出范围内暂无观察。")
        for r in observations:
            label = f"历史记录，已被 `{r['corrected_by']}` 更正" if r["corrected_by"] else "当前记录"
            lines.extend(["", f"- {METHOD[r['method_kind']]} · {OUTCOME[r['outcome']]}（{label}）",
                          f"  - 记录 `{r['id']}` · 观察时间 {stamp(r['observed_at'])} · 记录人 `{r['recorded_by']}`",
                          f"  - 环境：{literal(r['environment_summary'])}",
                          f"  - 证据：{literal(r['evidence_summary'])}"])
            if r["supersedes_id"]:
                lines.append(f"  - 更正原记录 `{r['supersedes_id']}`")
    return lines


def disclosure_lines(conn, evidence, cve_id, basis):
    basis.snapshot_ids.update(item["snapshot_id"] for item in evidence)
    basis.review_ids.update(item["review_id"] for item in evidence if item.get("review_id"))
    lines = []
    snapshot_keys = dict(conn.execute(select(source_snapshots.c.id, source_records.c.external_key)
        .select_from(source_snapshots.join(source_records, source_records.c.id == source_snapshots.c.record_id))
        .where(source_snapshots.c.id.in_({item["snapshot_id"] for item in evidence}))).all()) if evidence else {}
    for kind, label in (("poc", "PoC"), ("exp", "EXP"), ("unknown", "类型未明确")):
        items = sorted((x for x in evidence if x["kind"] == kind), key=lambda x: (
            x["source_key"], str(x["snapshot_id"]), x["status"], x.get("evidence_location") or "",
            tuple(x.get("reference_platforms", ())), str(x.get("review_id", ""))))
        if not items and kind == "unknown":
            continue
        if not items:
            lines.append(f"- {label}：未知，当前快照未见明确分类的声明。")
        for x in items[:DISPLAY_LIMIT]:
            source_key = x["source_key"]
            record_key = snapshot_keys.get(x["snapshot_id"], "")
            url = public_url(source_key, record_key, cve_id, x.get("source_url"))
            name = literal(f"{source_key} · {record_key}")
            source = f"[{name}](<{url}>)" if url else name
            lines.append(f"- {label}：{DISCLOSURE[x['status']]} · {source} · "
                         f"{'人工审核' if x.get('attribution') == 'analyst_review' else '公告声明'} · 快照 `{x['snapshot_id']}`")
            if x.get("reference_platforms"):
                lines.append("  - 公告引用的平台：" + "、".join(PLATFORM_NAMES[p] for p in x["reference_platforms"]))
            lines.append(f"  - 证据位置 {literal(x.get('evidence_location'))} · 上游修订 {stamp(x.get('upstream_updated_at'))}"
                         f" · 本地采集 {stamp(x.get('fetched_at'))} · 最近核查 {stamp(x.get('checked_at'))}")
        if len(items) > DISPLAY_LIMIT:
            lines.append(f"该类共 {len(items)} 条，展示 {DISPLAY_LIMIT} 条。")
    return lines


def require_public_poc(available):
    if not available:
        raise HTTPException(404, "research_report_unavailable")


def render_report(conn, cve_id, basis):
    v, rev = vulnerabilities.c, vulnerability_revisions.c
    data = one(conn, select(v.cve_id, v.first_seen_at, vulnerability_revisions).select_from(
        vulnerabilities.join(vulnerability_revisions, v.current_revision_id == rev.id)
    ).where(v.cve_id == cve_id), "cve_not_found")
    require_public_poc(report_identifiers(conn, [cve_id]))
    attach_disclosure(conn, [data])
    projection = data["projection"]
    lifecycle = {"published": "已公开", "reserved": "保留", "rejected": "已拒绝", "unknown": "未知"}
    severity = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "none": "无"}
    kev = {"listed": "已收录", "absent": "已同步目录中未收录", "unknown": "覆盖未知"}
    lines = [f"# {cve_id} 漏洞研究报告", "", literal(data["title"] or "来源未提供标题"), "",
             GENERATED_AT, f"- 本地首次观察 {stamp(data['first_seen_at'])}",
             f"- 修订 {data['revision_no']} · 修订时间 {stamp(data['effective_at'])} · 修订 ID `{data['id']}`",
             f"- 生命周期 {lifecycle[data['lifecycle_status']]} · 来源发布日期 {stamp(data['published_at'])}",
             "", "## 公告影响与条件", "", literal(data["description"] or "来源未提供影响摘要。"), "",
             f"- CISA KEV：{kev[data['kev_status']]}",
             f"- 严重性：{severity.get(data['severity'], '未知')} · CVSS {data['cvss_version'] or '版本未知'}"
             f" · 评分 {data['cvss_score'] if data['cvss_score'] is not None else '未知'}",
             f"- 来源评分向量：{literal(data['cvss_vector'])}"]
    impact = impact_dimensions(data["cvss_vector"])
    if impact:
        lines.append(f"- 所选 CVSS 的系统影响维度：{impact}")
    conflicts = projection.get("conflicts", {})
    if conflicts:
        lines.append("- 来源存在分歧：" + "、".join(FIELDS.get(k, literal(k)) for k in sorted(conflicts)))
    lines.extend(["", "## 受影响组件与版本", ""])
    ar = affected_ranges.c
    ranges = list(conn.execute(select(components.c.purl, components.c.namespace, components.c.name, ar.raw_range,
        ar.status, ar.parse_status, ar.current_claim_id).select_from(affected_ranges.join(components))
        .where(ar.vulnerability_id == data["vulnerability_id"]).order_by(components.c.namespace, components.c.name,
        ar.raw_range, ar.id).limit(DISPLAY_LIMIT + 1)))
    if not ranges:
        lines.append("已收录的公告尚无可定位的组件版本范围。")
    for row in ranges[:DISPLAY_LIMIT]:
        state = {"asserted": "来源声明", "disputed": "存在分歧", "retracted": "已撤回"}[row.status]
        parse = "已解析" if row.parse_status == "parsed" else "待人工解析"
        ref = f" · 声明 `{row.current_claim_id}`" if row.current_claim_id else ""
        lines.append(f"- {literal(row.purl or row.namespace+'/'+row.name)} · {literal(row.raw_range)} · {state} · {parse}{ref}")
    if len(ranges) > DISPLAY_LIMIT:
        lines.append(f"版本范围超过 {DISPLAY_LIMIT} 条，报告展示前 {DISPLAY_LIMIT} 条。")
    lines.extend(["", "## 当前公告的公开披露证据", ""])
    lines.extend(disclosure_lines(conn, data["disclosure_evidence"], cve_id, basis))
    rule = rule_for(conn, cve_id, data["revision_no"])
    basis.snapshot_ids.update(UUID(item["snapshot_id"]) for item in rule["ranges"])
    lines.extend(["", "## 自有资产的只读清单核查范围", "",
                  f"- CycloneDX 规则修订 {rule['revision']} · 可供核查的版本范围 {len(rule['ranges'])} 条"
                  f" · 缺少可用规则的范围 {rule['unassessed_ranges']} 条",
                  f"- 工作台下载路径 `/api/v1/vulnerabilities/{cve_id}/inventory-rule?revision={rule['revision']}`",
                  "- 清单核查只能说明所提供资产清单中的组件与版本。仍需核实清单日期、资产归属及运行配置。"])
    lines.extend(["", "## 本地核查记录", "", *verification_lines(conn, data["vulnerability_id"]),
                  "", "## 当前修订的来源依据", ""])
    fields, claims = cited_claims(conn, projection)
    basis.snapshot_ids.update(row.snapshot_id for row in claims[:DISPLAY_LIMIT])
    for row in claims[:DISPLAY_LIMIT]:
        url = public_url(row.key, row.external_key, cve_id, row.snapshot_url)
        title = literal(f"{row.key} · {row.external_key}")
        source = f"[{title}](<{url}>)" if url else title
        field = fields[row.id]
        role = "来源分歧" if str(row.id) in conflicts.get(field, []) else "选取依据"
        lines.append(f"- {FIELDS.get(field, literal(field))}（{role}）· {literal(row.evidence_locator)} · "
                     f"快照 `{row.snapshot_id}` · 采集 {stamp(row.fetched_at)} · {source}")
    if not claims:
        lines.append("当前修订没有字段级声明。")
    if len(claims) > DISPLAY_LIMIT:
        lines.append(f"字段声明超过 {DISPLAY_LIMIT} 条，展示前 {DISPLAY_LIMIT} 条。")
    return lines


def report_response(conn, identifier, lines, basis, preview, verify_basis, *, mapped_cve=None):
    filename = f"{identifier}-research.md"
    headers = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}
    generated_at = stamp(datetime.now(UTC))
    if preview or verify_basis:
        # Include every applicable current advisory, even a revision with no explicit disclosure.
        pairs = advisory_snapshot_pairs([mapped_cve or identifier])
        current = pairs.join(source_records, source_records.c.current_snapshot_id == pairs.c.snapshot_id).join(data_sources)
        basis.snapshot_ids.update(conn.scalars(select(pairs.c.snapshot_id).select_from(current).where(
            source_records.c.active, data_sources.c.key.in_(REVIEW_SOURCES))))
        canonical = [None if line is GENERATED_AT else line for line in lines]
        inputs = [identifier, canonical, sorted(map(str, basis.snapshot_ids)), sorted(map(str, basis.review_ids))]
        fingerprint = sha256(json.dumps(inputs, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        if verify_basis:
            if verify_basis != fingerprint:
                raise HTTPException(412, "research_report_changed", headers=headers)
            return Response(status_code=204, headers=headers)

    body = "\n".join(f"- 导出时间 {generated_at}" if line is GENERATED_AT else line for line in lines) + "\n"
    if preview:
        records = source_snapshots.join(source_records, source_records.c.id == source_snapshots.c.record_id).join(data_sources)
        sources = conn.execute(select(source_snapshots.c.id, data_sources.c.key, source_records.c.external_key)
            .select_from(records).where(source_snapshots.c.id.in_(basis.snapshot_ids)).order_by(
                data_sources.c.key, source_records.c.external_key, source_snapshots.c.id))
        snapshots = [{"snapshot_id": str(row.id), "source_key": row.key, "external_key": row.external_key} for row in sources]
        return JSONResponse({"identifier": identifier, "generated_at": generated_at, "basis": fingerprint,
                             "snapshots": snapshots, "body": body, "filename": filename}, headers=headers)
    return Response(body, media_type="text/markdown", headers={**headers, "Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/vulnerabilities/{cve_id}/research-report.md", dependencies=[Depends(expensive)])
def export_report(cve_id: str, preview: bool = False, verify_basis: BasisParam = None):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        identifier = cve_id.upper()
        basis = ReportBasis()
        lines = render_report(conn, identifier, basis)
        return report_response(conn, identifier, lines, basis, preview, verify_basis)


@router.get("/china/advisories/{native_id}/research-report.md", dependencies=[Depends(expensive)])
def export_china_report(native_id: str, preview: bool = False, verify_basis: BasisParam = None):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        row = one(conn, current_query.where(record.external_key == native_id.upper()), "advisory_not_found")
        require_public_poc(report_identifiers(conn, [row["cve_id"] or row["native_id"]]))
        include_evidence(conn, [row], international=True)
        attach_report_evidence(conn, row)
        basis = ReportBasis({row["snapshot_id"]})
        identifier = row["native_id"]
        url = public_url(row["source_key"], identifier, row["cve_id"], row["canonical_url"])
        lines = [f"# {identifier} 漏洞研究报告", "", literal(row["title"]), "",
                 GENERATED_AT, f"- 来源 {literal(row['source_key'])}",
                 f"- 公告发布日期 {row['published_at'] or '未知'} · 本地采集时间 {stamp(row['fetched_at'])}",
                 f"- 当前快照 `{row['snapshot_id']}` · 公告明示的 CVE：{row['cve_id'] or '未知'}"]
        if url:
            lines.append(f"- [来源公告](<{url}>)")
        lines.extend(["", "## 本公告及明示关联漏洞的披露依据", "",
                      *disclosure_lines(conn, row["report_evidence"], row["cve_id"], basis), "", "## 公告修订记录", ""])
        history = conn.execute(advisory_query.where(record.id == row["id"])
            .order_by(snap.fetched_at.desc(), snap.id.desc()).limit(DISPLAY_LIMIT+1)).mappings().all()
        for entry in history[:DISPLAY_LIMIT]:
            lines.append(f"- {stamp(entry['fetched_at'])} · {literal(entry['title'])} · 快照 `{entry['snapshot_id']}`")
        if len(history) > DISPLAY_LIMIT:
            lines.append(f"报告列出最近 {DISPLAY_LIMIT} 个快照。")
        observed = native_observations(conn, row["id"], limit=DISPLAY_LIMIT)
        lines.extend(["", "## 本公告的本地核查记录", ""])
        if not observed["data"]:
            lines.append("尚未登记本地观察。")
        for item in observed["data"]:
            basis.snapshot_ids.add(item["snapshot_id"])
            lines.extend(["", f"- {METHOD[item['method_kind']]} · {OUTCOME[item['outcome']]} · "
                          f"观察时间 {stamp(item['observed_at'])}",
                          f"  - 环境：{literal(item['environment_summary'])}",
                          f"  - 证据：{literal(item['evidence_summary'])}",
                          f"  - 快照 `{item['snapshot_id']}` · 记录 `{item['id']}` · 记录人 `{item['recorded_by']}`"])
        if observed["total"] > DISPLAY_LIMIT:
            lines.append(f"共有 {observed['total']} 条，报告列出最近 {DISPLAY_LIMIT} 条。")
        linked = row["cve_id"] and conn.scalar(select(vulnerabilities.c.id).where(
            vulnerabilities.c.cve_id == row["cve_id"], vulnerabilities.c.current_revision_id.is_not(None)))
        if linked:
            lines.extend(["", "## 关联 CVE 的影响范围与本地核查", "",
                          *render_report(conn, row["cve_id"], basis)])
        else:
            lines.extend(["", "## 影响范围及本地核查", "",
                          "当前中国版公告快照仅提供标题、日期和披露声明；详细影响与版本范围待核实。",
                          "该公告尚未关联国际目录中的 CVE 修订。"])
        return report_response(conn, identifier, lines, basis, preview, verify_basis, mapped_cve=row["cve_id"])
