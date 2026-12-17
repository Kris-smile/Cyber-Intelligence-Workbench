import { useEffect, useRef, useState } from "react";

import { ApiError, request } from "../api";
import type { Session } from "../api";
import { Button } from "../components/button";
import type { DisclosureReviewCoverage, Job, Source } from "./contracts";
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
          <div className="ciw-table-wrap"><table className="ciw-table">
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
      <DataView state={reviews} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data }) => data.length ? <div className="ciw-table-wrap"><table className="ciw-table">
          <thead><tr><th scope="col">来源</th><th scope="col">已核查 / 总快照</th>
            <th scope="col">最近本地核查</th><th scope="col">解析器版本</th></tr></thead>
          <tbody>{data.map((row) => <tr key={row.source_key}>
            <td>{sourceNames[row.source_key] ?? row.source_key}</td>
            <td>{row.reviewed_snapshots.toLocaleString("zh-CN")} / {row.total_snapshots.toLocaleString("zh-CN")}</td>
            <td>{row.last_reviewed_at ? time(row.last_reviewed_at) : "尚无核查记录"}</td>
            <td>{row.parser_version}</td>
          </tr>)}</tbody>
        </table></div> : <Empty>暂无适用披露核查的来源。</Empty>}
      </DataView>
    </Section>
  </>;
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
      <td><strong>{sourceNames[source.key] ?? source.key}</strong><span className="ciw-cell-description">{source.key}</span></td>
      <td>{source.coverage?.mode === "manual" ? "手动导入" : source.enabled ? "已启用" : "已停用"}</td>
      <td>{coverageText(source)}</td>
      <td>{time(source.last_success_at)}</td>
      <td>{time(source.next_due_at)}</td>
      <td>
        {isAdmin && source.enabled && source.coverage?.mode !== "manual" && source.key !== "analyst_metadata" && (
          <Button type="button" className="ciw-primary" disabled={submitting || pending} onClick={() => void syncNow()}>
            {submitting ? "正在提交…" : reported?.job?.result_ref?.complete === false ? "继续同步" : "立即同步"}
          </Button>
        )}
        {id && <div className="ciw-job" role="status">
          <Badge value={state ?? "queued"} />
          {reported?.job?.result_ref?.complete === false && <span>当前范围尚未读完</span>}
          {reported?.job?.last_error_code && <code>{reported.job.last_error_code}</code>}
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
