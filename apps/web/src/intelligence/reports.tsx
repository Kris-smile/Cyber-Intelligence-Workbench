import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { request } from "../api";
import type { Session } from "../api";
import { Button } from "../components/button";
import { formText, useCommand } from "./commands";
import { DataView, Empty, ErrorNotice, ListPager, Section, queryString, time, useData, usePagination } from "./shared";

type Report = { id: string; report_date: string; timezone: string; lock_version: number;
  current_draft_id: string; published_revision_id: string | null; updated_at: string };
type Item = { id: string; china_snapshot_id: string | null; reason: { identifier: string; title: string | null } };
type Revision = { id: string; revision_no: number; body_markdown: string; created_at: string; items?: Item[] };
type Detail = Report & { current_draft: Revision; published_revision: Revision | null; selected_revision?: Revision };
type Job = { state: string; last_error_code: string | null; result_ref?: { report_id?: string } };

function reportStatus(r: Report) {
  if (!r.published_revision_id) return "草稿";
  return r.current_draft_id === r.published_revision_id ? "已发布" : "新版待发布";
}

export function ReportsView({ session }: { session: Session }) {
  const pager = usePagination();
  const [refresh, setRefresh] = useState(0);
  const [job, setJob] = useState<string>();
  const [pollError, setPollError] = useState<unknown>();
  const [jobError, setJobError] = useState("");
  const [retry, setRetry] = useState(0);
  const command = useCommand(session);
  const settings = useData<{ timezone: string }>("/settings", refresh);
  const list = useData<Report[]>(`/reports${queryString({ cursor: pager.cursor })}`, refresh);
  useEffect(() => {
    if (!job) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const status = await request<Job>(`/jobs/${job}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (status.state === "succeeded" && status.result_ref?.report_id) {
          window.location.hash = `/reports/${status.result_ref.report_id}`;
        } else if (status.state === "failed" || status.state === "succeeded") {
          setJobError(status.last_error_code === "report_timezone_conflict" ? "该日期已有其他时区的日报，请使用原时区。" : `生成失败（${status.last_error_code ?? "无结果"}）`);
          setJob(undefined);
        } else timer = setTimeout(poll, 1600);
      } catch (err) { if (!controller.signal.aborted) setPollError(err); }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [job, retry]);
  async function generate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = new FormData(e.currentTarget);
    setPollError(undefined); setJobError("");
    const data = await command.submit<{ job_id: string }>("/reports/generate", {
      report_date: formText(fields, "day"), timezone: formText(fields, "zone"),
    });
    if (data) setJob(data.job_id);
  }
  return <>
    <DataView state={settings} onRetry={() => setRefresh(x => x + 1)}>{({ data }) => <form className="ciw-filters" onSubmit={generate}>
      <label>日报日期<input type="date" name="day" required defaultValue={new Intl.DateTimeFormat("sv-SE", {timeZone:data.timezone}).format(new Date())} /></label>
      <label>统计时区<input name="zone" required maxLength={64} defaultValue={data.timezone} /></label>
      <Button className="ciw-primary" disabled={command.pending || !!job}>生成草稿</Button>
    </form>}</DataView>
    {command.error !== undefined && <ErrorNotice error={command.error} />}
    {job && !pollError && <p role="status">正在生成日报…</p>}
    {pollError !== undefined && <ErrorNotice error={pollError} onRetry={() => { setPollError(undefined); setRetry(x=>x+1); }} />}
    {jobError && <p role="alert">{jobError}</p>}
    <DataView state={list} onRetry={() => setRefresh(x=>x+1)}>{({ data, next_cursor }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table"><thead><tr><th>日报日期</th><th>时区</th><th>状态</th><th>更新时间</th></tr></thead>
        <tbody>{data.map(r => <tr key={r.id}><td><a className="ciw-id" href={`#/reports/${r.id}`}>{r.report_date}</a></td><td>{r.timezone}</td>
        <td>{reportStatus(r)}</td><td>{time(r.updated_at)}</td></tr>)}</tbody></table></div> : <Empty>暂无日报，选择日期即可生成第一份草稿。</Empty>}
      <ListPager {...pager} next={next_cursor} />
    </>}</DataView>
  </>;
}

function Article({ revision }: { revision: Revision }) {
  // Render the generated heading/list subset as React text, including analyst-edited input.
  const sections = revision.body_markdown.split(/\n\s*\n/);
  return <article className="ciw-article">{sections.map((section, i) => <div key={i}>
    {section.split("\n").map((line, j) => line.startsWith("## ") ? <h3 key={j}>{line.slice(3)}</h3>
      : line.startsWith("# ") ? <h2 key={j}>{line.slice(2)}</h2> : <p key={j}>{line.startsWith("- ") ? `• ${line.slice(2)}` : line}</p>)}
  </div>)}</article>;
}

export function ReportDetail({ id, revisionId, session }: { id: string; revisionId?: string; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const pager = usePagination();
  const [selected, setSelected] = useState<Revision>();
  const path = `/reports/${encodeURIComponent(id)}`;
  const detail = useData<Detail>(path + queryString({revision_id:revisionId}), refresh);
  const history = useData<Revision[]>(`${path}/revisions${queryString({cursor:pager.cursor})}`, refresh);
  const cmd = useCommand(session);
  const reload = () => { setSelected(undefined); setRefresh(x=>x+1); };
  async function edit(e: FormEvent<HTMLFormElement>, report: Detail) {
    e.preventDefault();
    const fields = new FormData(e.currentTarget);
    const ai = formText(fields, "ai");
    const saved = await cmd.submit(`${path}/revisions`, {body_markdown:formText(fields,"body"), ...(ai ? {ai_run_id:ai} : {})}, report.lock_version, "POST");
    if (saved) reload();
  }
  return <DataView state={detail} onRetry={reload}>{({ data:r }) => {
    const showing = selected ?? r.selected_revision ?? r.current_draft;
    return <>
      <p className="ciw-window">{r.report_date} · {r.timezone} · {reportStatus(r)} · 正在查看第 {showing.revision_no} 版</p>
      <div className="ciw-report-controls">
        {showing.id !== r.current_draft_id && <button className="ciw-secondary" onClick={()=>{setSelected(undefined); window.location.hash = `/reports/${id}`;}}>查看当前草稿</button>}
        {r.published_revision && showing.id !== r.published_revision.id && <button className="ciw-secondary" onClick={()=>setSelected(r.published_revision!)}>查看已发布版</button>}
        {showing.id === r.current_draft_id && showing.id !== r.published_revision_id && <Button className="ciw-primary" disabled={cmd.pending}
          onClick={async()=>{ if (await cmd.submit(`${path}/publish`, {revision_id:showing.id}, r.lock_version, "POST")) reload(); }}>发布当前版本</Button>}
      </div>
      {cmd.error !== undefined && <ErrorNotice error={cmd.error} onRetry={reload} />}
      <Article revision={showing} />
      {!!showing.items?.length && <details className="ciw-expand ciw-panel"><summary>查看入选条目（{showing.items.length}）</summary>
        <ul>{showing.items.map(item=><li key={item.id}><a className="ciw-text-link" href={item.china_snapshot_id
          ? `#/source-snapshots/${item.china_snapshot_id}` : `#/vulnerabilities/${encodeURIComponent(item.reason.identifier)}`}>{item.reason.identifier}</a> {item.reason.title}</li>)}</ul>
      </details>}
      {showing.id === r.current_draft_id && <details className="ciw-expand ciw-panel" key={showing.id}><summary>编辑新版本</summary>
        <form className="ciw-form" onSubmit={e=>edit(e,r)}><label>日报正文<textarea rows={12} required maxLength={32000} name="body" defaultValue={showing.body_markdown} /></label>
          <label>引用已采纳的 AI 研判 ID（可选）<input name="ai" /></label><Button disabled={cmd.pending} className="ciw-primary">保存新版本</Button></form></details>}
      <Section title="版本历史"><DataView state={history} onRetry={reload}>{({data, next_cursor})=><>
        <ul>{data.map(rev=><li key={rev.id}><button className="ciw-secondary" onClick={()=>setSelected(rev)}>第 {rev.revision_no} 版</button> {time(rev.created_at)} {rev.id===r.published_revision_id ? "· 已发布" : ""}</li>)}</ul>
        <ListPager {...pager} next={next_cursor} /></>}</DataView></Section>
    </>;
  }}</DataView>;
}
