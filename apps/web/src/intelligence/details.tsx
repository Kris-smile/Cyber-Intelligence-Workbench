import { useState } from "react";
import { request } from "../api";
import type { Session } from "../api";

import { ReportDisclosure, PlatformReferences, ReviewLink, locationLabel, observationLabel, upstreamTimeLabel } from "./editions";
import { DisclosureSubmission } from "./disclosure-suggestion";
import { DocumentActions } from "./document-preview";
import { reviewSources } from "./review-location";
import { Button } from "../components/button";
import { ArtifactTable, VulnerabilityTable, componentName } from "./catalogs";
import type {
  ArtifactDetail, ArtifactRevision, Claim, ComponentDetail, FieldProvenance, Revision, Snapshot, Vulnerability, VulnerabilityDetail,
} from "./contracts";
import { Badge, DataView, Definition, Empty, ErrorNotice, ListPager, Section, label, queryString, time, useData, usePagination } from "./shared";

const percent = new Intl.NumberFormat("zh-CN", { style: "percent", maximumFractionDigits: 5 });

export function VulnerabilityView({ id }: { id: string }) {
  const path = `/vulnerabilities/${encodeURIComponent(id)}`;
  const [refresh, setRefresh] = useState(0);
  const record = useData<VulnerabilityDetail>(path, refresh, true);
  return (
    <DataView state={record} onRetry={() => setRefresh((previous) => previous + 1)}>
      {({ data }) => (
        <>
          <Section title={data.title || "漏洞摘要"}>
            {data.description && <p className="ciw-reading">{data.description}</p>}
            <Definition values={[
              ["严重性", <Badge value={data.severity} />],
              ["优先级", <Badge value={data.priority} />],
              ["CVSS", data.cvss_score == null ? "未知" : `${data.cvss_score}${data.cvss_version ? ` · v${data.cvss_version}` : ""}`],
              ["向量", data.cvss_vector && <code>{data.cvss_vector}</code>],
              ["CVE 状态", <Badge value={data.lifecycle_status} />],
              ["CISA KEV", <Badge value={data.kev_status} />],
              ["FIRST EPSS（未来 30 天）", data.field_provenance.epss
                ? `${percent.format(data.field_provenance.epss.probability)} · ${data.field_provenance.epss.date}` : "未知"],
              ["发布日期", time(data.published_at)],
              ["最近变更", time(data.effective_at)],
            ]} />
            <div className="ciw-digest-links ciw-panel-link">
              <a className="ciw-text-link" href={`#/research-tasks/new/${encodeURIComponent(data.cve_id)}`}>新建修复核查任务 →</a>
              <DocumentActions href={`/api/v1${path}/inventory-rule`} title="资产清单核查规则（JSON）" format="json" />
            </div>
          </Section>
          <ReportDisclosure onInvalidated={() => setRefresh(n => n + 1)} sourceHref={`#${path}`} items={data.disclosure_evidence} check={data.disclosure_check}
            available={data.research_report_available} pending={data.pending_report_review} href={`/api/v1${path}/research-report.md`} />
          <Section title="受影响组件">
            {data.ranges.length ? (
              <div className="ciw-table-wrap"><table className="ciw-table">
                <thead><tr><th scope="col">组件</th><th scope="col">来源版本范围</th>
                  <th scope="col">解析状态</th><th scope="col">声明状态</th></tr></thead>
                <tbody>{data.ranges.map((range, index) => (
                  <tr key={`${range.component_id}:${index}`}>
                    <td><a className="ciw-id" href={`#/components/${encodeURIComponent(range.component_id)}`}>
                      {componentName(range)}
                    </a></td>
                    <td><code>{range.raw_range}</code></td>
                    <td><Badge value={range.parse_status} /></td>
                    <td><Badge value={range.status} /></td>
                  </tr>
                ))}</tbody>
              </table></div>
            ) : <Empty>暂无已关联的组件范围。</Empty>}
          </Section>
          <Section title="公开材料"><ArtifactTable rows={data.artifacts} /></Section>
          <ClaimsView claims={data.claims} provenance={data.field_provenance} />
          <RevisionsView path={path} />
        </>
      )}
    </DataView>
  );
}

const claimFields: Record<string, string> = {
  lifecycle_status: "CVE 状态", title: "标题", description: "描述", severity: "严重性",
  epss: "FIRST EPSS", cvss: "CVSS", kev_status: "CISA KEV", published_at: "发布日期", affected: "受影响组件",
  affected_range: "受影响范围", unresolved_component: "待确认组件", record_status: "公告状态",
  public_disclosure: "披露状态", public_disclosure_link: "关联披露声明", visibility: "可见性",
};
const claimActions: Record<string, string> = { assert: "声明", correct: "更正", retract: "撤回" };

function ClaimsView({ claims, provenance }: { claims: Claim[]; provenance?: FieldProvenance }) {
  const selected = new Set(Object.values(provenance?.fields ?? {}));
  const alternatives = new Set(Object.values(provenance?.conflicts ?? {}).flat());
  const kevSnapshot = provenance?.coverage?.kev_snapshot_id;

  return (
    <Section title="来源声明">
      {kevSnapshot && <p className="ciw-reading">
        KEV 未收录依据 <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(kevSnapshot)}`}>完整目录快照</a>
      </p>}
      {claims.length ? (
        <div className="ciw-table-wrap"><table className="ciw-table">
          <thead><tr><th scope="col">字段</th><th scope="col">变更</th><th scope="col">来源快照</th><th scope="col">采集时间</th></tr></thead>
          <tbody>{claims.map((claim) => (
            <ClaimRow key={claim.id} claim={claim} selected={selected.has(claim.id)}
              disagrees={alternatives.has(claim.id)} />
          ))}</tbody>
        </table></div>
      ) : <Empty>暂无关联来源声明。</Empty>}
    </Section>
  );
}

function ClaimRow({ claim, selected, disagrees }: { claim: Claim; selected: boolean; disagrees: boolean }) {
  const summary = claimSummary(claim);
  return (
    <tr>
      <td>{claimFields[claim.field] ?? claim.field}
        {summary && <span className="ciw-cell-description">{summary}</span>}
      </td>
      <td>{claimActions[claim.action] ?? claim.action}
        {(selected || disagrees) && <span className="ciw-cell-description">{selected ? "当前采用" : "来源分歧"}</span>}
      </td>
      <td><a className="ciw-id" href={`#/source-snapshots/${encodeURIComponent(claim.snapshot_id)}`}>{claim.source_key}</a>
        {claim.evidence_locator && <span className="ciw-cell-description">{claim.evidence_locator}</span>}</td>
      <td>{time(claim.fetched_at)}</td>
    </tr>
  );
}

function claimSummary({ field, value }: Claim) {
  if ((field === "public_disclosure" || field === "public_disclosure_link") && value && typeof value === "object"
      && "kind" in value && typeof value.kind === "string" && "status" in value && typeof value.status === "string") {
    return observationLabel({ kind: value.kind, status: value.status });
  }
  if (field === "epss" && value && typeof value === "object" && "probability" in value && typeof value.probability === "number"
      && "date" in value && typeof value.date === "string") {
    return `${percent.format(value.probability)} · ${value.date}`;
  }
  if (field === "cvss" && value != null && typeof value === "object" && "score" in value) {
    return typeof value.score === "number" ? String(value.score) : undefined;
  }
  if (typeof value !== "string") return undefined;
  if (["title", "description"].includes(field)) return value;
  if (["kev_status", "lifecycle_status", "record_status", "visibility"].includes(field)) return label(value);
  if (field === "published_at") return time(value);
}

function RevisionsView({ path }: { path: string }) {
  const [refresh, setRefresh] = useState(0);
  const pagination = usePagination();
  const revisions = useData<Revision[]>(`${path}/revisions${queryString({ cursor: pagination.cursor })}`, refresh);
  return (
    <Section title="修订历史">
      <DataView state={revisions} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data, next_cursor }) => (
          <>
            {data.length ? <div className="ciw-table-wrap"><table className="ciw-table">
              <thead><tr><th scope="col">修订</th><th scope="col">变更时间</th>
                <th scope="col">严重性</th><th scope="col">CVE 状态</th><th scope="col">CISA KEV</th><th scope="col">资产规则</th></tr></thead>
              <tbody>{data.map((revision) => (
                <tr key={revision.id ?? revision.revision_no}><td>{revision.revision_no}</td><td>{time(revision.effective_at)}</td>
                  <td><Badge value={revision.severity} /></td><td><Badge value={revision.lifecycle_status} /></td>
                  <td><Badge value={revision.kev_status} /></td><td><DocumentActions
                    href={`/api/v1${path}/inventory-rule?revision=${revision.revision_no}`}
                    title={`第 ${revision.revision_no} 版规则`} format="json" /></td></tr>
              ))}</tbody>
            </table></div> : <Empty>暂无修订。</Empty>}
            <ListPager next={next_cursor} {...pagination} />
          </>
        )}
      </DataView>
    </Section>
  );
}

export function ComponentView({ id, session }: { id: string; session: Session }) {
  const path = `/components/${encodeURIComponent(id)}`;
  const [refresh, setRefresh] = useState(0);
  const record = useData<ComponentDetail>(path, refresh);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>();
  const pagination = usePagination();
  const vulns = useData<Vulnerability[]>(`/vulnerabilities${queryString({ component_id: id, cursor: pagination.cursor })}`, refresh);

  async function watch(enabled: boolean) {
    setSaving(true);
    setError(undefined);
    try {
      await request(`${path}/watch`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ enabled }),
      });
      setRefresh((previous) => previous + 1);
    } catch (failure) {
      setError(failure);
    } finally {
      setSaving(false);
    }
  }

  return (
    <DataView state={record} onRetry={() => setRefresh((previous) => previous + 1)}>
      {({ data }) => (
        <>
          <Section title={componentName(data)}>
            <Definition values={[
              ["组件 ID", <code>{id}</code>],
              ["生态", data.ecosystem], ["软件包标识", data.purl && <code>{data.purl}</code>],
              ["状态", <Badge value={data.status} />], ["关注状态", data.watched ? "已关注" : "未关注"],
            ]} />
            <Button type="button" className="ciw-primary" disabled={saving} onClick={() => void watch(!data.watched)}>
              {data.watched ? "取消关注" : "关注组件"}
            </Button>
            {error !== undefined && <ErrorNotice error={error} />}
          </Section>
          <Section title="组件别名">
            {data.aliases.length ? (
              <div className="ciw-table-wrap"><table className="ciw-table">
                <thead><tr><th scope="col">别名</th><th scope="col">类型</th><th scope="col">状态</th></tr></thead>
                <tbody>{data.aliases.map((alias) => (
                  <tr key={alias.id ?? `${alias.alias_kind}:${alias.normalized_value}`}><td><code>{alias.normalized_value}</code></td>
                    <td>{alias.alias_kind}</td><td><Badge value={alias.status} />
                      {alias.evidence_snapshot_id && <span className="ciw-cell-description">
                        <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(alias.evidence_snapshot_id)}`}>来源快照</a>
                      </span>}</td></tr>
                ))}</tbody>
              </table></div>
            ) : <Empty>暂无组件别名。</Empty>}
          </Section>
          <Section title="关联 CVE">
            <DataView state={vulns} onRetry={() => setRefresh((previous) => previous + 1)}>
              {({ data: rows, next_cursor }) => (
                <>
                  <VulnerabilityTable rows={rows} emptyText="暂无关联 CVE。" />
                  <ListPager next={next_cursor} {...pagination} />
                </>
              )}
            </DataView>
          </Section>
        </>
      )}
    </DataView>
  );
}

export function SnapshotView({ id, session }: { id: string; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const snapshot = useData<Snapshot>(`/source-snapshots/${encodeURIComponent(id)}`, refresh);
  return (
    <DataView state={snapshot} onRetry={() => setRefresh((previous) => previous + 1)}>
      {({ data }) => (
        <>
          <Section title={data.source_key}>
            <Definition values={[
              ["上游记录", data.external_key], ["采集时间", time(data.fetched_at)],
              [upstreamTimeLabel(data.source_key), time(data.upstream_updated_at)],
              ["内容摘要", data.sha256 && <code>{data.sha256}</code>],
              ["上游记录摘要", data.upstream_sha256 && <code>{data.upstream_sha256}</code>],
              ["保存片段大小", data.byte_size == null ? undefined : `${data.byte_size.toLocaleString("zh-CN")} B`],
              ["来源地址", data.canonical_url && <code>{data.canonical_url}</code>],
            ]} />
          </Section>
          <SnapshotReview snapshot={data} />
          {Boolean(data.analyst_observations?.length) && <Section title="人工确认的披露判断">
            <ul className="ciw-observations">{data.analyst_observations?.map((item) => <li key={item.review_id}>
              <strong>{observationLabel(item)} · {locationLabel(item.evidence_location)}</strong>
              {time(item.checked_at)} · 审核人 {item.reviewed_by}<ReviewLink observation={item} />
            </li>)}</ul></Section>}
          {["cve_program", "cnvd", "cnnvd"].includes(data.source_key) && <Section title="公告摘录 AI 审阅">
            {data.disclosure_excerpts?.length
              ? <DisclosureSubmission key={data.id} excerpts={data.disclosure_excerpts} session={session} />
              : <Empty>该快照暂无可提交的公告摘录。</Empty>}
          </Section>}
        </>
      )}
    </DataView>
  );
}

function SnapshotReview({ snapshot }: { snapshot: Snapshot }) {
  const review = snapshot.disclosure_review;
  if (!review && !reviewSources.includes(snapshot.source_key)) return null;
  return <Section title="快照披露核查">
    {review ? <>
      {review.requires_recheck && <p>此快照待新版解析器复核，下方为上次核查的记录。</p>}
      <Definition values={[["本地核查时间", time(review.checked_at)], ["解析器版本", review.parser_version],
        ["核查范围", snapshot.reference_reviewed ? "已检查公告引用栏目" : "已存披露声明"]]} />
      {review.observations.length ? <div className="ciw-table-wrap"><table className="ciw-table">
        <thead><tr><th scope="col">公告声明</th><th scope="col">证据位置</th></tr></thead>
        <tbody>{review.observations.map((item, index) => <tr key={index}>
          <td>{observationLabel(item)}</td><td>{locationLabel(item.evidence_location)}<PlatformReferences platforms={item.reference_platforms} /></td>
        </tr>)}</tbody>
      </table></div> : <Empty>已核查，此快照无披露声明。</Empty>}
    </> : <Empty>此快照尚未进行本地核查。</Empty>}
  </Section>;
}

export function ArtifactView({ id }: { id: string }) {
  const path = `/public-artifacts/${encodeURIComponent(id)}`;
  const [refresh, setRefresh] = useState(0);
  const artifact = useData<ArtifactDetail>(path, refresh);
  const pagination = usePagination();
  const revisions = useData<ArtifactRevision[]>(`${path}/revisions${queryString({ cursor: pagination.cursor })}`, refresh);

  return (
    <DataView state={artifact} onRetry={() => setRefresh((previous) => previous + 1)}>
      {({ data }) => (
        <>
          <Section title="披露观察">
            <Definition values={[
              ["材料类型", data.kind], ["披露状态", <Badge value={data.disclosure_status} />],
              ["可见性", <Badge value={data.visibility} />], ["最近变更", time(data.effective_at)],
            ]} />
          </Section>
          <ClaimsView claims={data.claims ?? []} />
          <Section title="修订历史">
            <DataView state={revisions} onRetry={() => setRefresh((previous) => previous + 1)}>
              {({ data: rows, next_cursor }) => (
                <>
                  {rows.length ? <div className="ciw-table-wrap"><table className="ciw-table">
                    <thead><tr><th scope="col">修订</th><th scope="col">变更时间</th>
                      <th scope="col">披露状态</th><th scope="col">可见性</th></tr></thead>
                    <tbody>{rows.map((row) => (
                      <tr key={row.id ?? row.revision_no}><td>{row.revision_no}</td><td>{time(row.effective_at)}</td>
                        <td><Badge value={row.disclosure_status} /></td><td><Badge value={row.visibility} /></td></tr>
                    ))}</tbody>
                  </table></div> : <Empty>暂无修订。</Empty>}
                  <ListPager next={next_cursor} {...pagination} />
                </>
              )}
            </DataView>
          </Section>
        </>
      )}
    </DataView>
  );
}
