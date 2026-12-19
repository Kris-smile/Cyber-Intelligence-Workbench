import { useState } from "react";
import type { Dashboard, Source } from "./contracts";
import { VulnerabilityTable } from "./catalogs";
import { Badge, DataView, Empty, Section, queryString, time, useData } from "./shared";
import { sourceNames } from "./sources";
import { SyncProgress } from "./sync-progress";

type MetricProps = { title: string; value: number | null; scope: string } & (
  { href: string } | { onClick: () => void; expanded: boolean; controls: string }
);

function Metric(props: MetricProps) {
  const { title, value, scope } = props;
  const content = <>
    <span className="ciw-metric-heading">{title}<span aria-hidden="true">{"href" in props ? "↗" : props.expanded ? "−" : "+"}</span></span>
    <strong>{value == null ? "—" : value.toLocaleString("zh-CN")}</strong>
    <small>{value == null ? "等待来源数据" : scope}</small>
  </>;
  return "href" in props ? <a className="ciw-metric" href={props.href}>{content}</a> : (
    <button type="button" className="ciw-metric" aria-expanded={props.expanded} aria-controls={props.controls} onClick={props.onClick}>{content}</button>
  );
}

function SourceCoverage({ sources }: { sources: Source[] }) {
  return <Section title="来源覆盖">
    {sources.length ? <ul className="ciw-coverage">{sources.map(source => {
      const latest = source.latest_job;
      return <li key={source.key}>
        <span className="ciw-status-dot" data-ready={Boolean(source.last_success_at && latest?.state === "succeeded" && latest.result_ref?.complete)} aria-hidden="true" />
        <div>
          <strong>{sourceNames[source.key] ?? source.key}</strong>
          <div className="ciw-muted">{source.last_success_at ? `上次完整同步 ${time(source.last_success_at)}` : "尚无完整同步"}</div>
          {latest && <SyncProgress job={latest} />}
        </div>
      </li>;
    })}</ul> : <Empty>暂无已配置的来源。</Empty>}
    <a className="ciw-text-link ciw-panel-link" href="#/sources">查看数据来源 <span aria-hidden="true">→</span></a>
  </Section>;
}

export function DashboardView() {
  const [refresh, setRefresh] = useState(0);
  const [showPocEvidence, setShowPocEvidence] = useState(false);
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const state = useData<Dashboard>(`/dashboard${queryString({ timezone })}`, refresh);
  const reload = () => setRefresh(previous => previous + 1);

  return <DataView state={state} onRetry={reload}>{({ data }) => <>
    <div className="ciw-overview-toolbar">
      <p>统计日 <strong>{data.date}</strong><span className="ciw-zone">{data.timezone}</span></p>
      <div className="ciw-digest-links"><a href="#/reports/research-digest" className="ciw-text-link">近 48 小时研究选题 →</a>
        <button type="button" className="ciw-secondary" onClick={reload}>刷新数据</button></div>
    </div>
    <div className="ciw-metrics">
      <Metric title="新增漏洞" value={data.metrics.new_cves} scope="今日首次入库的 CVE" href="#/vulnerabilities" />
      <Metric title="高危漏洞" value={data.metrics.high_risk_cves} scope="有效评级为高危或严重的 CVE" href="#/vulnerabilities" />
      <Metric title="新增 PoC 披露" value={data.metrics.new_poc_disclosures} scope="今日首次记录 PoC 的公告"
        expanded={showPocEvidence} controls="daily-poc-evidence" onClick={() => setShowPocEvidence(open => !open)} />
      <Metric title="待核查任务" value={data.metrics.open_research_tasks} scope="进行中及待审核的任务" href="#/research-tasks" />
    </div>
    <section className="ciw-panel" aria-label="今日 PoC 披露依据" id="daily-poc-evidence" hidden={!showPocEvidence}>
      <h2>今日 PoC 披露依据</h2>
      {data.new_poc_evidence.length ? <>
        <p className="ciw-window">共 {data.metrics.new_poc_disclosures} 份公告，显示最近 {data.new_poc_evidence.length} 份的首次记录。</p>
        <ul className="ciw-observations">{data.new_poc_evidence.map(item => <li key={item.snapshot_id}>
          <a className="ciw-id" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}`}>{item.external_key}</a>
          <span className="ciw-cell-description">{sourceNames[item.source_key] ?? item.source_key}</span>
        </li>)}</ul>
      </> : <p className="ciw-muted">{data.metrics.new_poc_disclosures == null ? "尚无可统计的披露来源。" : "统计日内没有首次记录 PoC 的公告。"}</p>}
      <a className="ciw-text-link ciw-panel-link" href="#/public-artifacts">前往 PoC / EXP 中心 →</a>
    </section>
    <div className="ciw-overview-columns">
      <div>
        <Section title="优先修复核查">
          {data.remediation_queue.length ? <ol className="ciw-triage-list">
            {data.remediation_queue.map(item => <li key={item.cve_id}>
              <div className="ciw-triage-title"><a className="ciw-id" href={`#/vulnerabilities/${encodeURIComponent(item.cve_id)}`}>{item.cve_id}</a>
                <Badge value={item.priority} /></div>
              {item.title && <p>{item.title}</p>}
              <p className="ciw-cell-description">{[
                item.watched_match && "命中关注组件", item.kev_status === "listed" && "CISA KEV 已收录",
                item.score_conflicted ? "CVSS 来源有分歧" : item.cvss_score != null && `CVSS ${item.cvss_score}`,
              ].filter(Boolean).join(" · ")}</p>
              {item.open_task_id
                ? <a className="ciw-text-link" href={`#/research-tasks/${encodeURIComponent(item.open_task_id)}`}>查看已有任务 →</a>
                : <a className="ciw-text-link" href={`#/research-tasks/new/${encodeURIComponent(item.cve_id)}`}>登记核查任务 →</a>}
            </li>)}
          </ol> : <Empty>尚无符合优先核查条件的 CVE。</Empty>}
        </Section>
        <Section title="最近更新">
          <VulnerabilityTable rows={data.recent} emptyText="尚无已导入的 CVE。" />
        </Section>
      </div>
      <div>
        <Section title="工作区动态">
          <dl className="ciw-overview-summary">
            <div><dt>今日更新 CVE</dt><dd><a className="ciw-text-link" href="#/trends">{data.metrics.new_cves == null ? "—" : data.updated_cves}</a></dd></div>
            <div><dt>KEV 已收录 CVE</dt><dd>{data.kev_listed > 0 || data.sources.some(s => s.key === "cisa_kev" && s.last_success_at) ? data.kev_listed : "—"}</dd></div>
            <div><dt>AI 分析待审阅</dt><dd><a className="ciw-text-link" href="#/ai-runs">{data.pending_reviews} 项</a></dd></div>
            <div><dt>最近发布的日报</dt><dd>{data.latest_published_report
              ? <a className="ciw-text-link" href={`#/reports/${data.latest_published_report.id}/revisions/${data.latest_published_report.published_revision_id}`}>{data.latest_published_report.report_date}</a>
              : <a className="ciw-text-link" href="#/reports">暂无发布</a>}</dd></div>
            <div><dt>关注组件命中 CVE</dt><dd><a className="ciw-text-link" href="#/components">{data.watch_configured ? data.watched_matches : "未配置"}</a></dd></div>
          </dl>
        </Section>
        <SourceCoverage sources={data.sources} />
      </div>
    </div>
  </>}</DataView>;
}
