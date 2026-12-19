import { useEffect, useRef, useState } from "react";

import { ApiError, request } from "../api";
import type { Session } from "../api";
import { Button } from "../components/button";
import type { DisclosureReviewCoverage, Job, Source } from "./contracts";
import { reviewHref, reviewLabels, type ReviewStatus } from "./review-location";
import { Badge, DataView, Empty, ErrorNotice, Section, time, useData } from "./shared";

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

type SyncState = { id: string; job?: Pick<Job, "state" | "last_error_code" | "result_ref"> };
type SyncMap = Record<string, SyncState>;

const syncErrors: Record<string, string> = {
  source_rate_limited: "上游限制了请求频率",
  source_network_error: "网络连接失败",
  source_http_error: "上游服务返回错误",
  source_response_too_large: "上游响应超过大小限制",
  source_address_blocked: "上游地址不符合来源配置",
  source_url_blocked: "上游链接不符合来源配置",
  source_unsupported_encoding: "上游返回了不支持的编码",
  source_commit_history_gap: "增量更新缺少中间版本",
  source_catalog_regressed: "上游目录版本回退",
  source_incomplete_catalog: "上游返回的目录不完整",
  source_incomplete_delta: "上游增量记录不完整",
  source_invalid_cursor: "同步断点无效",
  source_invalid_pagination: "上游分页信息无效",
  source_invalid_json: "上游返回的 JSON 格式无效",
  source_invalid_schema: "上游数据结构无法识别",
  source_record_missing: "上游缺少预期的公告",
  source_record_mismatch: "上游公告与请求编号不符",
  source_invalid_inventory: "待核对的漏洞清单格式无效",
  source_not_registered: "来源尚未登记",
};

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
  const [syncs, setSyncs] = useState<SyncMap>({});

  function track(key: string, sync: SyncState) {
    setSyncs((previous) => ({ ...previous, [key]: sync }));
    if (sync.job?.state === "succeeded") setRefresh((previous) => previous + 1);
  }

  return <>
    <nav className="ciw-operation-links" aria-label="工作流入口">
      <a href="#/ai-runs">查看分析任务 <span aria-hidden="true">↗</span></a>
      <a href="#/reports">校阅日报 <span aria-hidden="true">↗</span></a>
      <a href="#/settings">配置日程与 Telegram 通知 <span aria-hidden="true">↗</span></a>
    </nav>
    <Section title="上游同步">
      <DataView state={sources} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data }) => data.length ? (
          <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
            <thead><tr><th scope="col">来源</th><th scope="col">状态</th><th scope="col">覆盖范围</th><th scope="col">上次成功更新</th>
              <th scope="col">下次计划同步</th><th scope="col">同步</th></tr></thead>
            <tbody>{data.map((source) => (
              <SourceRow key={source.key} source={source} session={session} sync={syncs[source.key]} track={track} />
            ))}</tbody>
          </table></div>
        ) : <Empty>暂无已配置的来源。</Empty>}
      </DataView>
    </Section>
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

function SourceRow({ session, source, sync, track }: {
  session: Session;
  source: Source;
  sync?: SyncState;
  track: (key: string, sync: SyncState) => void;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>();
  const [pollingError, setPollingError] = useState<unknown>();
  const [pollGeneration, setPollGeneration] = useState(0);
  const attemptKey = useRef<string>(undefined);
  const update = useRef(track);
  useEffect(() => { update.current = track; }, [track]);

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
        update.current(source.key, { id: job.id, job });
        if (job.state !== "succeeded" && job.state !== "failed") timer = setTimeout(poll, 2500);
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
  }, [id, isAdmin, pending, pollGeneration, source.key]);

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
      track(source.key, { id: result.job_id });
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
      <td data-label="上次成功更新">{time(source.last_success_at)}</td>
      <td data-label="下次计划同步">{time(source.next_due_at)}</td>
      <td data-label="同步">
        {isAdmin && source.enabled && source.coverage?.mode !== "manual" && source.key !== "analyst_metadata" && (
          <Button type="button" className="ciw-primary" disabled={submitting || pending} onClick={() => void syncNow()}>
            {submitting ? "正在提交…" : reported?.job?.result_ref?.complete === false ? "继续同步" : "立即同步"}
          </Button>
        )}
        {id && <div className="ciw-job" role="status">
          <Badge value={state ?? "queued"} />
          {reported?.job?.result_ref?.complete === false && <span>当前范围尚未读完</span>}
          {reported?.job?.last_error_code && <span>
            {syncErrors[reported.job.last_error_code] ?? "同步发生错误"}<code className="ciw-cell-description">{reported.job.last_error_code}</code>
          </span>}
        </div>}
        {error !== undefined && <ErrorNotice error={error} />}
        {pollingError !== undefined && <ErrorNotice error={pollingError} onRetry={() => {
          setPollingError(undefined);
          setPollGeneration((previous) => previous + 1);
        }} />}
      </td>
    </tr>
  );
}
