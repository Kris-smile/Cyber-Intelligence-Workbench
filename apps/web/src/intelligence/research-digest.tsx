import { useState } from "react";

import { componentName } from "./catalogs";
import type { DisclosureEvidence } from "./contracts";
import { DocumentActions } from "./document-preview";
import { AdvisoryLink, PlatformReferences, ReviewLink, locationLabel, observationLabel } from "./editions";
import { Badge, DataView, Empty, label, time, useData } from "./shared";
import { sourceNames } from "./sources";

type DigestEntry = {
  identifier: string;
  cve_id: string | null;
  title: string | null;
  severity: string | null;
  cvss_score: number | null;
  impact_summary?: string | null;
  score_conflicted: boolean;
  kev_status: string | null;
  observed_at: string;
  upstream_updated_at: string | null;
  published_at: string | null;
  source_key: string | null;
  source_url: string | null;
  watched_component: boolean;
  recent_upstream: boolean;
  snapshot_id: string | null;
  observations: DisclosureEvidence[];
  changes: string[];
  components: { ecosystem: string; namespace: string; name: string; raw_range: string; status: string }[];
  more_components: boolean;
  detail_path: string;
};

type Digest = {
  hours: number;
  window_start: string;
  window_end: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: DigestEntry[];
};

const changeNames: Record<string, string> = {
  first_seen: "首次观察", advisory_update: "公告修订", disclosure_review: "披露核查", disclosure_change: "披露声明变化",
};

function DisclosureStatus({ entry, kind }: { entry: DigestEntry; kind: "poc" | "exp" | "unknown" }) {
  const records = entry.observations.filter(item => item.kind === kind);
  if (kind === "unknown" && !records.length) return null;
  const statuses = Array.from(new Set(records.map(item => label(item.status))));
  return <span><strong>{kind === "unknown" ? "类型未注明" : kind === "poc" ? "PoC" : "EXP"}</strong> {statuses.join("、") || "未知"}</span>;
}

function DigestItem({ entry }: { entry: DigestEntry }) {
  const detail = entry.detail_path.startsWith("#/vulnerabilities/") ? entry.detail_path
    : `#/vulnerabilities/${encodeURIComponent(entry.cve_id ?? entry.identifier)}`;
  return <article className="ciw-panel ciw-digest-item">
    <header>
      <a className="ciw-id" href={detail}>{entry.identifier}</a>
      {entry.changes.map(change => <span key={change}>{changeNames[change] ?? change}</span>)}
    </header>
    {entry.title && <h2><a href={detail}>{entry.title}</a></h2>}
    {entry.impact_summary && <p>所选 CVSS 的系统影响维度 · {entry.impact_summary}</p>}
    <div className="ciw-digest-impact">
      {entry.watched_component && <span>命中关注组件</span>}
      {entry.recent_upstream && <span>窗口内有上游修订</span>}
      <span>严重性 <Badge value={entry.severity} /></span>
      <span>CVSS {entry.cvss_score ?? "未知"}{entry.score_conflicted && "（来源分歧）"}</span>
      <span>CISA KEV {label(entry.kev_status)}</span>
    </div>
    <div className="ciw-digest-disclosures" aria-label="当前披露声明">
      <DisclosureStatus entry={entry} kind="poc" />
      <DisclosureStatus entry={entry} kind="exp" />
      <DisclosureStatus entry={entry} kind="unknown" />
    </div>
    {entry.components.length > 0 && <details className="ciw-expand">
      <summary>受影响组件与版本</summary>
      <ul>{entry.components.map((item, i) => <li key={i}>
        <code>{componentName(item)}</code> · {item.raw_range} · {label(item.status)}
      </li>)}</ul>
      {entry.more_components && <a className="ciw-text-link" href={detail}>查看其余受影响范围 →</a>}
    </details>}
    {entry.observations.length > 0 && <details className="ciw-expand">
      <summary>核对披露证据（{entry.observations.length} 条）</summary>
      <ul className="ciw-observations">{entry.observations.map((item, i) => <li key={i}>
        <span>{observationLabel(item)} · 来源公告 </span><AdvisoryLink source={item.source_key} url={item.source_url} />
        {item.snapshot_id && <> · <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}`}>来源快照</a></>}
        {item.attribution === "analyst_review" && <ReviewLink observation={item} />}
        <PlatformReferences platforms={item.reference_platforms} />
        <div className="ciw-cell-description">{locationLabel(item.evidence_location)} · 本地采集 {time(item.fetched_at)} · 上游日期 {time(item.upstream_updated_at)}</div>
      </li>)}</ul>
    </details>}
    <footer>
      <span>首次披露 {entry.published_at
        ? /^\d{4}-\d{2}-\d{2}$/.test(entry.published_at) ? entry.published_at : time(entry.published_at)
        : "未知"}</span>
      <span>上游修订 {time(entry.upstream_updated_at)}</span>
      <span>本地观察 {time(entry.observed_at)}</span>
      {entry.source_url && entry.source_key && <AdvisoryLink source={entry.source_key} url={entry.source_url} />}
      {entry.snapshot_id && <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(entry.snapshot_id)}`}>
        {entry.source_key && (sourceNames[entry.source_key] ?? entry.source_key)} 快照</a>}
    </footer>
  </article>;
}

export function ResearchDigestView() {
  const [hours, setHours] = useState(48);
  const [page, setPage] = useState(1);
  const [recentOnly, setRecentOnly] = useState(true);
  const [publishedOnly, setPublishedOnly] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const filters = `hours=${hours}&recent_only=${recentOnly}&published_only=${publishedOnly}`;
  const state = useData<Digest>(`/research-digest?${filters}&page=${page}&page_size=15`, refresh);
  const reload = () => setRefresh(n => n + 1);
  return <>
    <div className="ciw-report-controls" role="group" aria-label="本地观察窗口">
      {[48, 72].map(value => <button type="button" key={value} className="ciw-secondary"
        aria-pressed={hours === value} onClick={() => { setHours(value); setPage(1); }}>最近 {value} 小时</button>)}
      <label className="ciw-consent"><input type="checkbox" checked={recentOnly}
        onChange={e => { setRecentOnly(e.target.checked); setPage(1); }} />仅看窗口内上游更新</label>
      <label className="ciw-consent"><input type="checkbox" checked={publishedOnly}
        onChange={e => { setPublishedOnly(e.target.checked); setPage(1); }} />仅看窗口内首次披露</label>
      <button type="button" className="ciw-secondary" onClick={reload}>刷新速览</button>
      <DocumentActions href={`/api/v1/research-digest.md?${filters}`} title="本期精选（最多 15 条，Markdown）" format="markdown" />
    </div>
    <DataView state={state} onRetry={reload}>{({ data }) => <>
      <p className="ciw-window">本地观察窗口 {time(data.window_start)} 至 {time(data.window_end)} · 共 {data.total.toLocaleString("zh-CN")} 条漏洞</p>
      {data.items.length ? <div>{data.items.map(entry => <DigestItem key={entry.identifier} entry={entry} />)}</div>
        : <Empty>该窗口内暂无已入库的漏洞变化。<a className="ciw-text-link" href="#/sources">查看采集状态</a></Empty>}
      {data.total_pages > 1 && <nav className="ciw-pagination" aria-label="选题速览分页">
        <button type="button" className="ciw-secondary" disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>上一页</button>
        <span>第 {data.page} / {data.total_pages} 页</span>
        <button type="button" className="ciw-secondary" disabled={data.page >= data.total_pages} onClick={() => setPage(data.page + 1)}>下一页</button>
      </nav>}
    </>}</DataView>
  </>;
}
