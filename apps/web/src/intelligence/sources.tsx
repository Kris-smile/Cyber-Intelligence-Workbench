import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, request } from "../api";
import type { Session } from "../api";
import { Button } from "../components/button";
import type { DisclosureReviewCoverage, Job, Source, SyncJob } from "./contracts";
import { reviewHref, reviewLabels, type ReviewStatus } from "./review-location";
import { DataView, Empty, ErrorNotice, Section, time, useData } from "./shared";
import { SyncProgress } from "./sync-progress";
import { NvdHistory } from "./nvd-history";

export const sourceNames: Record<string, string> = {
  cve_program: "CVE Program",
  cisa_kev: "CISA KEV",
  osv: "OSV",
  github_advisory: "GitHub Advisory Database",
  nvd: "NIST NVD",
  epss: "FIRST EPSS",
  cnvd: "国家信息安全漏洞共享平台（CNVD）",
  cnnvd: "国家信息安全漏洞库（CNNVD）",
  analyst_metadata: "人工来源",
};

type SyncState = { id: string; job?: SyncJob };

function coverageText(source: Source) {
  const coverage = source.coverage;
  switch (coverage?.mode) {
    case "manual": return "已复核公告 · 按批导入";
    case "official_delta": return "CVE 官方增量";
    case "full_catalog": return `KEV 完整目录 · ${coverage.count ?? "—"} 条`;
    case "epss_inventory":
      return `评分日期 ${coverage.updated_through ?? "—"} · 已核对 ${coverage.checked ?? "—"} 个 CVE，匹配 ${coverage.matched ?? "—"} 个`;
    case "nvd_modified":
      return `修订窗口 ${time(coverage.updated_from)} 至 ${time(coverage.updated_through)} · ${coverage.read ?? "—"} / ${coverage.total ?? "—"} 条`;
    case "modified_index":
    case "reviewed_window":
      return `Maven / Composer · ${time(coverage.updated_from)} 至 ${time(coverage.updated_through)}`;
    default: return "待同步";
  }
}

export function SourcesView({ session }: { session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const sources = useData<Source[]>("/sources", refresh, true);
  const reviews = useData<DisclosureReviewCoverage[]>("/disclosure-reviews/coverage", refresh, true);
  const refreshSources = useCallback(() => setRefresh(previous => previous + 1), []);

  return <>
    <nav className="ciw-operation-links" aria-label="工作流入口">
      <a href="#/ai-runs">查看分析任务 <span aria-hidden="true">↗</span></a>
      <a href="#/reports">校阅日报 <span aria-hidden="true">↗</span></a>
      <a href="#/settings">配置日程与 Telegram 通知 <span aria-hidden="true">↗</span></a>
    </nav>
    <Section title="上游同步">
      <button className="ciw-secondary" type="button" onClick={refreshSources}>刷新采集状态</button>
      <DataView state={sources} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data }) => data.length ? (
          <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
            <thead><tr><th scope="col">来源</th><th scope="col">状态</th><th scope="col">覆盖范围</th><th scope="col">上次完整同步</th>
              <th scope="col">下次计划同步</th><th scope="col">同步</th></tr></thead>
            <tbody>{data.map((source) => (
              <SourceRow key={source.key} source={source} session={session} onRefresh={refreshSources} />
            ))}</tbody>
          </table></div>
        ) : <Empty>暂无已配置的来源。</Empty>}
      </DataView>
    </Section>
    <NvdHistory />
    <Section title="本地披露核查覆盖">
      <p className="ciw-reading">每份当前或历史快照单独计数。点击数量可查看对应公告。</p>
      <a className="ciw-text-link" href={reviewHref({ status: "pending", source: "", page: 1, limit: 25 })}>查看全部待核查快照</a>
      <DataView state={reviews} onRetry={() => setRefresh(n => n + 1)}>
        {({ data }) => data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
          <thead><tr><th scope="col">来源</th><th scope="col">已核查 / 总快照</th><th scope="col">待核查</th>
            <th scope="col">有披露声明</th><th scope="col">未见披露声明</th><th scope="col">最近本版核查</th></tr></thead>
          <tbody>{data.map(row => <tr key={row.source_key}>
            <td data-label="来源">{sourceNames[row.source_key] ?? row.source_key}</td>
            <td data-label="已核查 / 总快照">{row.total_snapshots
              ? <>{row.reviewed_snapshots.toLocaleString("zh-CN")} / <a className="ciw-text-link" href={reviewHref({ source: row.source_key, status: "all", page: 1, limit: 25 })}
                aria-label={`查看 ${sourceNames[row.source_key]} 全部 ${row.total_snapshots} 份快照`}>
                {row.total_snapshots.toLocaleString("zh-CN")}</a></>
              : "尚无公告快照"}</td>
            <td data-label="待核查"><CoverageCount row={row} status="pending" count={row.pending_snapshots} /></td>
            <td data-label="有披露声明"><CoverageCount row={row} status="with_evidence" count={row.with_evidence} /></td>
            <td data-label="未见披露声明"><CoverageCount row={row} status="without_evidence" count={row.without_evidence} /></td>
            <td data-label="最近本版核查">{row.last_reviewed_at ? time(row.last_reviewed_at) : "尚无本版核查记录"}
              <span className="ciw-cell-description">解析器 {row.parser_version}</span></td>
          </tr>)}</tbody>
        </table></div> : <Empty>暂无适用披露核查的来源。</Empty>}
      </DataView>
    </Section>
  </>;
}

function CoverageCount({ row, status, count }: { row: DisclosureReviewCoverage; status: ReviewStatus; count: number }) {
  if (!row.total_snapshots) return <>—</>;
  if (!count) return <>{count ?? "—"}</>;
  return <a className="ciw-text-link" href={reviewHref({ source: row.source_key, status, page: 1, limit: 25 })}
    aria-label={`${sourceNames[row.source_key]} · ${reviewLabels[status]} ${count} 份`}>{count.toLocaleString("zh-CN")}</a>;
}

function SourceRow({ session, source, onRefresh }: {
  session: Session;
  source: Source;
  onRefresh: () => void;
}) {
  const [tracked, setTracked] = useState<{ source: Source; sync: SyncState }>();
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>();
  const [pollingError, setPollingError] = useState<unknown>();
  const [pollGeneration, setPollGeneration] = useState(0);
  const attemptKey = useRef<string>(undefined);
  const sync = tracked?.source === source ? tracked.sync : undefined;
  const reported = sync ?? (source.latest_job && { id: source.latest_job.id, job: source.latest_job });
  const id = reported?.id;
  const state = reported?.job?.state;
  const pending = id != null && state !== "succeeded" && state !== "failed";
  const isAdmin = session.user.role === "admin";
  useEffect(() => {
    if (!id || !pending || !isAdmin) return;
    const jobId = id;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let retries = 0;

    async function poll() {
      try {
        const job = await request<Job>(`/jobs/${encodeURIComponent(jobId)}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setPollingError(undefined);
        retries = 0;
        setTracked({ source, sync: { id: job.id, job } });
        if (job.state === "succeeded" || job.state === "failed") onRefresh();
        else timer = setTimeout(poll, 2500);
      } catch (failure) {
        if (controller.signal.aborted) return;
        setPollingError(failure);
        const transient = !(failure instanceof ApiError) || failure.status === 429 || failure.status >= 500;
        if (transient && retries++ < 2) timer = setTimeout(poll, 6000);
      }
    }

    timer = setTimeout(poll, 1000);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [id, isAdmin, pending, pollGeneration, source, onRefresh]);

  async function syncNow() {
    setSubmitting(true);
    setError(undefined);
    setPollingError(undefined);
    attemptKey.current ??= crypto.randomUUID();
    try {
      const result = await request<{ job_id: string }>(`/sources/${encodeURIComponent(source.key)}/sync`, {
        method: "POST",
        headers: { "X-CSRF-Token": session.csrf_token, "Idempotency-Key": attemptKey.current },
      });
      setTracked({ source, sync: { id: result.job_id } });
      onRefresh();
      attemptKey.current = undefined;
    } catch (failure) {
      setError(failure);
      if (failure instanceof ApiError && failure.status === 409) attemptKey.current = undefined;
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <tr>
      <td data-label="来源"><strong>{sourceNames[source.key] ?? source.key}</strong><span className="ciw-cell-description">{source.key}</span></td>
      <td data-label="状态">{source.coverage?.mode === "manual" ? "手动导入" : source.enabled ? "已启用" : "已停用"}</td>
      <td data-label="覆盖范围">{coverageText(source)}</td>
      <td data-label="上次完整同步">{source.last_success_at ? time(source.last_success_at) : "尚无完整同步"}</td>
      <td data-label="下次计划同步">{source.auto_sync_enabled === false
        ? "自动采集已关闭" : time(source.next_due_at)}</td>
      <td data-label="同步">
        {isAdmin && source.enabled && source.coverage?.mode !== "manual" && source.key !== "analyst_metadata" && (
          <Button type="button" className="ciw-primary" disabled={submitting || pending} onClick={() => void syncNow()}>
            {submitting ? "正在提交…" : !pending && (source.coverage?.coverage_complete === false ||
              (reported?.job?.result_ref?.complete === false && !reported.job.result_ref.stale)) ? "继续同步" : "立即同步"}
          </Button>
        )}
        {id && <SyncProgress job={reported?.job ?? { id, state: "queued" }} />}
        {error !== undefined && <ErrorNotice error={error} />}
        {pollingError !== undefined && <ErrorNotice error={pollingError} onRetry={() => {
          setPollingError(undefined);
          setPollGeneration((previous) => previous + 1);
        }} />}
      </td>
    </tr>
  );
}
