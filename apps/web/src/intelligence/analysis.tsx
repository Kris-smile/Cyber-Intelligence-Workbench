import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { Session } from "../api";
import { Button } from "../components/button";
import { formText, useCommand } from "./commands";
import { locationLabel, observationLabel } from "./editions";
import { DataView, Definition, Empty, ErrorNotice, ListPager, Section, queryString, time, useData, usePagination } from "./shared";

type RevisionAgent = "vulnerability_triage" | "defensive_static_review";
type Agent = RevisionAgent | "disclosure_suggestion";
const revisionAgents: Record<RevisionAgent, string> = { vulnerability_triage: "漏洞研判", defensive_static_review: "防御性静态审阅" };
const agents: Record<Agent, string> = { ...revisionAgents, disclosure_suggestion: "公告披露建议" };
const decisions: Record<string, string> = { pending: "待审核", accepted: "已采纳", rejected: "已拒绝", needs_changes: "需修改" };
const runStates: Record<string, string> = { queued: "已排队", dispatched: "已派发", dispatching: "派发中", running: "分析中",
  retry_wait: "等待重试", succeeded: "已完成", failed: "失败" };
type Profile = { key: string; model_id: string; config_version: string };
type Run = { id: string; agent_key: Agent; state: string; review_status?: string; created_at: string; snapshot_id?: string };
type Revision = { id: string; revision_no: number; effective_at: string };
type Input = { id: string; field: string; value: string; source_key?: string; snapshot_id?: string; locator?: string };
type Output = { summary: string; findings: { statement: string; kind: string; confidence: string; evidence_ids: string[] }[];
  defensive_actions: { action: string; evidence_ids: string[] }[]; unknowns: string[] };
type Suggestion = { schema_version: string; snapshot_id: string; excerpt_id: string; quote: string; kind: string; status: string };
type Analysis = Run & { inputs: Input[]; last_error_code?: string; model_id: string; config_version: string;
  prompt_version: string; schema_version: string; vulnerability_revision_id?: string; artifact_revision_id?: string;
  reviews: { id: string; decision: string; note?: string; created_at: string; reviewer_id: string }[] } & (
  { agent_key: RevisionAgent; output?: Output | null } | { agent_key: "disclosure_suggestion"; output?: Suggestion | null });

function RevisionForm({ agent, target, profile, session }: { agent: RevisionAgent; target: string; profile: Profile; session: Session }) {
  const triage = agent === "vulnerability_triage";
  const path = "/" + (triage ? "vulnerabilities" : "public-artifacts") + "/" + encodeURIComponent(target) + "/revisions";
  const pager = usePagination();
  const [refresh, setRefresh] = useState(0);
  const revisions = useData<Revision[]>(path + queryString({ cursor: pager.cursor }), refresh);
  const cmd = useCommand(session);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const revision = formText(fields, "revision");
    const payload = triage ? { vulnerability_revision_id: revision } : {
      artifact_revision_id: revision, redacted_excerpt: formText(fields, "excerpt"), excerpt_consent: fields.has("consent"),
    };
    const run = await cmd.submit<Run>("/ai-runs", { agent_key: agent, model_profile_key: profile.key, ...payload });
    if (run) window.location.hash = `/ai-runs/${run.id}`;
  }
  return <DataView state={revisions} onRetry={() => setRefresh((n) => n + 1)}>{({ data, next_cursor }) =>
    data.length ? <>
      <form className="ciw-form" onSubmit={submit}>
        <label>目标修订<select name="revision" key={data[0].id}>{data.map((r) =>
          <option value={r.id} key={r.id}>修订 {r.revision_no} · {time(r.effective_at)}</option>)}</select></label>
        {!triage && <>
          <label>脱敏片段（最多 800 字、20 行）<textarea required name="excerpt" maxLength={800} /></label>
          <label className="ciw-consent"><input type="checkbox" name="consent" required />我已脱敏并同意将该片段发送给配置的模型。</label>
        </>}
        <Button className="ciw-primary" disabled={cmd.pending}>提交模型分析</Button>
        {cmd.error !== undefined && <ErrorNotice error={cmd.error} />}
      </form>
      <ListPager {...pager} next={next_cursor} />
    </> : <Empty>该目标暂无可分析的修订。</Empty>
  }</DataView>;
}

function AnalysisForm({ profile, session }: { profile: Profile; session: Session }) {
  const [agent, setAgent] = useState<RevisionAgent>("vulnerability_triage");
  const [target, setTarget] = useState("");
  return <>
    <p className="ciw-window">当前模型 <strong>{profile.model_id}</strong></p>
    <form className="ciw-filters" onSubmit={(event) => {
      event.preventDefault();
      const value = formText(new FormData(event.currentTarget), "target");
      setTarget(agent === "vulnerability_triage" ? value.toUpperCase() : value);
    }}>
      <label>分析类型<select value={agent} onChange={(e) => { setAgent(e.target.value as RevisionAgent); setTarget(""); }}>
        {Object.entries(revisionAgents).map(([key, title]) => <option key={key} value={key}>{title}</option>)}</select></label>
      <label>{agent === "vulnerability_triage" ? "CVE 编号" : "公开材料 ID"}<input name="target" required
        key={agent} maxLength={64} placeholder={agent === "vulnerability_triage" ? "国际版已收录的 CVE 编号" : undefined}
        onChange={() => setTarget("")} /></label>
      <Button className="ciw-secondary">选择修订</Button>
    </form>
    {target && <RevisionForm key={agent + target} target={target} agent={agent} profile={profile} session={session} />}
  </>;
}

function NewAnalysis({ session }: { session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const profiles = useData<Profile[]>("/model-profiles", refresh);
  return <Section title="新建分析"><DataView state={profiles} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) => data.length
    ? <AnalysisForm profile={data[0]} session={session} />
    : <Empty>模型未启用。管理员配置模型后可提交分析。</Empty>}</DataView>
    <p className="ciw-cell-description">公告披露建议从来源快照中选择摘录提交。</p>
  </Section>;
}

export function AnalysisView({ session, pendingDisclosure }: { session: Session; pendingDisclosure: boolean }) {
  const pager = usePagination();
  const [refresh, setRefresh] = useState(0);
  const path = "/ai-runs" + queryString({ cursor: pager.cursor,
    agent_key: pendingDisclosure ? "disclosure_suggestion" : undefined,
    review_status: pendingDisclosure ? "pending" : undefined });
  const runs = useData<Run[]>(path, refresh);
  const reload = () => setRefresh((n) => n + 1);
  return <>
    <nav className="ciw-editions" aria-label="模型审核">
      <a href="#/ai-runs" aria-current={!pendingDisclosure ? "page" : undefined}>全部分析</a>
      <a href="#/ai-runs/disclosure-queue" aria-current={pendingDisclosure ? "page" : undefined}>披露建议待审队列</a>
    </nav>
    {!pendingDisclosure && <NewAnalysis session={session} />}
    <Section title={pendingDisclosure ? "待审核建议" : "分析记录"}><DataView state={runs} onRetry={reload}>{({ data, next_cursor }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table"><thead><tr><th>分析类型</th><th>提交时间</th><th>运行状态</th><th>人工审核</th></tr></thead>
        <tbody>{data.map((r) => <tr key={r.id}><td><a className="ciw-id" href={`#/ai-runs/${r.id}`}>{agents[r.agent_key]}</a>
          {r.snapshot_id && <a className="ciw-cell-description ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(r.snapshot_id)}`}>来源快照</a>}</td>
          <td>{time(r.created_at)}</td><td>{runStates[r.state] ?? r.state}</td><td>{decisions[r.review_status ?? ""] ?? "—"}</td></tr>)}</tbody>
      </table></div> : <Empty>{pendingDisclosure ? "暂无待审核的披露建议。" : "暂无分析记录。"}</Empty>}
      <ListPager next={next_cursor} {...pager} />
    </>}</DataView></Section>
  </>;
}

export function AnalysisDetail({ id, session }: { id: string; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const cmd = useCommand(session);
  const path = "/ai-runs/" + encodeURIComponent(id);
  const state = useData<Analysis>(path, refresh, true);
  const runState = state.status === "ready" ? state.value.data.state : undefined;
  useEffect(() => {
    if (!runState || runState === "succeeded" || runState === "failed") return;
    const timer = setTimeout(() => setRefresh((n) => n + 1), 3500);
    return () => clearTimeout(timer);
  }, [runState, refresh]);
  return <DataView state={state} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) => <>
    <Section title={agents[data.agent_key]}>
      <Definition values={[
        ["模型", data.model_id], ["运行状态", runStates[data.state] ?? data.state], ["提交时间", time(data.created_at)],
        data.agent_key === "disclosure_suggestion"
          ? ["来源快照", data.snapshot_id && <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(data.snapshot_id)}`}>{data.snapshot_id}</a>]
          : ["目标修订", data.vulnerability_revision_id || data.artifact_revision_id], ["模型配置版本", data.config_version],
        ["提示词版本", data.prompt_version], ["输出模式版本", data.schema_version], ["人工审核", decisions[data.review_status ?? ""] ?? "—"],
        ...(data.last_error_code ? [["错误码", data.last_error_code] as [string, string]] : []),
      ]} />
    </Section>
    {data.agent_key === "disclosure_suggestion" && <DisclosureResult run={data} />}
    {data.agent_key !== "disclosure_suggestion" && data.output && <Section title="模型输出"><p className="ciw-reading">{data.output.summary}</p>
      <ul className="ciw-observations">
        {data.output.findings.map((f, i) => <li key={i}><strong>{f.kind === "source_claim" ? "模型引用的来源声明" : "AI 推断"}</strong>
          {f.statement} <span className="ciw-muted">置信度 {({ high: "高", medium: "中", low: "低" } as Record<string, string>)[f.confidence]}</span>
          <EvidenceReferences ids={f.evidence_ids} inputs={data.inputs} /></li>)}
        {data.output.defensive_actions.map((a, i) => <li key={`action-${i}`}><strong>防御建议</strong>{a.action}
          <EvidenceReferences ids={a.evidence_ids} inputs={data.inputs} /></li>)}
        {data.output.unknowns.map((unknown) => <li key={unknown}>待核实 · {unknown}</li>)}
      </ul>
    </Section>}
    {data.state === "succeeded" && <Section title="追加人工审核">
    {data.agent_key === "disclosure_suggestion" && <p className="ciw-window">采纳后，工作台会将该建议登记为此快照的人工判断。后续审核可更正结论。</p>}
    <form className="ciw-form" onSubmit={async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const fields = new FormData(form);
      if (await cmd.submit(path + "/reviews", { decision: formText(fields, "decision"), note: formText(fields, "note") || null })) {
        form.reset(); setRefresh((n) => n + 1);
      }
    }}>
      <label>结论<select name="decision" required defaultValue=""><option value="" disabled>请选择</option>
        <option value="accepted" disabled={data.agent_key === "disclosure_suggestion" && (!data.output || data.output.status === "unknown")}>采纳</option>
        <option value="rejected">拒绝</option><option value="needs_changes">需修改</option></select></label>
      <label>审核说明<textarea name="note" maxLength={400} /></label>
      <Button className="ciw-primary" disabled={cmd.pending}>保存审核</Button>
      {cmd.error !== undefined && <ErrorNotice error={cmd.error} />}
    </form></Section>}
    {data.reviews.length > 0 && <Section title="审核历史"><ul className="ciw-observations">{data.reviews.map((r) =>
      <li key={r.id}><strong>{decisions[r.decision]} · {time(r.created_at)}</strong>{r.note} <span className="ciw-cell-description">审核人 {r.reviewer_id}</span></li>)}</ul></Section>}
  </>}</DataView>;
}

function DisclosureResult({ run }: { run: Extract<Analysis, { agent_key: "disclosure_suggestion" }> }) {
  const { output } = run;
  const input = run.inputs[0];
  return <>
    <Section title="提交的公告摘录">
      {input && <><p className="ciw-window">{locationLabel(input.locator)}</p>
        <blockquote className="ciw-quote">{input.value}</blockquote></>}
    </Section>
    {output ? <Section title="AI 披露建议">
      <p className="ciw-reading">{output.status === "unknown" ? "模型没有给出明确的披露建议。" : observationLabel(output)}</p>
      {output.quote && <><p className="ciw-window">模型引用的原文</p><blockquote className="ciw-quote">{output.quote}</blockquote></>}
    </Section> : run.state === "failed" && <Empty>此次分析未生成可供审核的建议。</Empty>}
    <a className="ciw-text-link" href="#/ai-runs/disclosure-queue">返回披露建议待审队列</a>
  </>;
}

function EvidenceReferences({ ids, inputs }: { ids: string[]; inputs: Input[] }) {
  return <details className="ciw-expand"><summary>查看依据（{ids.length}）</summary>
    <ul>{ids.map((id) => {
      const input = inputs.find((item) => item.id === id);
      return <li key={id}>{input?.snapshot_id && <a className="ciw-text-link" href={`#/source-snapshots/${input.snapshot_id}`}>{input.source_key} · </a>}
        {input?.locator ?? id}<span className="ciw-cell-description">{input?.value}</span></li>;
    })}</ul>
  </details>;
}
