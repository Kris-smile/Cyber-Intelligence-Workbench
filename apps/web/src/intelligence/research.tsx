import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import type { Session } from "../api";
import { Button } from "../components/button";
import { formText, useCommand } from "./commands";
import { Badge, DataView, Definition, Empty, ErrorNotice, ListPager, Section, queryString, time, useData, usePagination } from "./shared";

type Task = { id: string; title: string; objective: string; cve_id: string; status: string; lock_version: number };
type Result = { id: string; observed_at: string; outcome: string; method_kind: string; evidence_summary: string;
  environment_summary: string; supersedes_id?: string | null; recorded_by: string };

export function ResearchView({ session, newTaskCve }: { session: Session; newTaskCve?: string }) {
  const [refresh, setRefresh] = useState(0);
  const pager = usePagination();
  const command = useCommand(session);
  const tasks = useData<Task[]>(`/research-tasks${queryString({ cursor: pager.cursor })}`, refresh);
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const result = await command.submit<Task>("/research-tasks", {
      cve_id: formText(fields, "cve_id").toUpperCase(), title: formText(fields, "title"), objective: formText(fields, "objective"),
    });
    if (result) window.location.hash = `/research-tasks/${result.id}`;
  }
  return <>
    <details className="ciw-panel ciw-expand" open={newTaskCve ? true : undefined}><summary>新建研究任务</summary>
      <form className="ciw-form" onSubmit={create}>
        <label>CVE 编号<input required name="cve_id" defaultValue={newTaskCve} placeholder="国际版已收录的 CVE 编号" pattern="[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,23}" /></label>
        <label>任务标题<input required maxLength={180} name="title" defaultValue={newTaskCve ? `${newTaskCve} 补丁核查` : ""} /></label>
        <label>验证目标<textarea required maxLength={2400} name="objective" /></label>
        <Button className="ciw-primary" disabled={command.pending}>创建任务</Button>
      </form>
      {command.error !== undefined && <ErrorNotice error={command.error} />}
    </details>
    <DataView state={tasks} onRetry={() => setRefresh((n) => n + 1)}>{({ data, next_cursor }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table"><thead><tr><th>研究任务</th><th>CVE</th><th>状态</th></tr></thead>
        <tbody>{data.map((task) => <tr key={task.id}><td><a className="ciw-id" href={`#/research-tasks/${task.id}`}>{task.title}</a></td>
          <td>{task.cve_id}</td><td><Badge value={task.status} /></td></tr>)}</tbody></table></div> : <Empty>暂无人工研究任务。</Empty>}
      <ListPager next={next_cursor} {...pager} />
    </>}</DataView>
  </>;
}

export function ResearchDetail({ id, session }: { id: string; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const [correction, setCorrection] = useState("");
  const [importMessage, setImportMessage] = useState("");
  const [importedTime, setImportedTime] = useState("");
  const pager = usePagination();
  const command = useCommand(session);
  const statusCommand = useCommand(session);
  const path = "/research-tasks/" + encodeURIComponent(id);
  const task = useData<Task>(path, refresh, true);
  const results = useData<Result[]>(`${path}/results${queryString({ cursor: pager.cursor })}`, refresh);
  const reload = () => setRefresh((n) => n + 1);
  async function importInventory(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    const form = input.form;
    if (!file || !form) return;
    try {
      if (file.size > 16384) throw new Error();
      const value = JSON.parse(await file.text());
      if (input.files?.[0] !== file || !form.isConnected) return;
      if (value.schema_version !== "ciw-inventory-1" || value.method_kind !== "inventory"
          || !["confirmed", "failed", "inconclusive"].includes(value.outcome)
          || typeof value.observed_at !== "string" || !/^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(value.observed_at)
          || typeof value.environment_summary !== "string" || !value.environment_summary.trim() || value.environment_summary.length > 1800
          || typeof value.evidence_summary !== "string" || !value.evidence_summary.trim() || value.evidence_summary.length > 2400) throw new Error();
      const observed = new Date(value.observed_at);
      const local = new Date(observed.getTime() - observed.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
      for (const [name, text] of Object.entries({method: "inventory", outcome: value.outcome,
        environment: value.environment_summary, evidence: value.evidence_summary, observed: local})) {
        const control = form.elements.namedItem(name) as HTMLInputElement;
        control.value = text;
      }
      setImportedTime(observed.toISOString());
      setImportMessage("已填入清单验证结果，请复核后保存。");
    } catch {
      setImportMessage("无法读取结果。请选择 16 KiB 以内的 CIW 清单验证 JSON 文件。");
    }
  }

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    const result = await command.submit<Result>(path + "/results", {
      method_kind: formText(fields, "method"), outcome: formText(fields, "outcome"),
      environment_summary: formText(fields, "environment"), evidence_summary: formText(fields, "evidence"),
      observed_at: importedTime || new Date(formText(fields, "observed")).toISOString(), supersedes_id: correction || null,
    });
    if (result) { form.reset(); setImportMessage(""); setImportedTime(""); setCorrection(""); pager.reset(); reload(); }
  }
  return <DataView state={task} onRetry={reload}>{({ data }) => <>
    <Section title={data.title}>
      <p className="ciw-reading">{data.objective}</p>
      <Definition values={[["关联 CVE", <a className="ciw-id" href={`#/vulnerabilities/${data.cve_id}`}>{data.cve_id}</a>], ["状态", <Badge value={data.status} />]]} />
      <form className="ciw-filters ciw-inline-form" onSubmit={async (event) => {
        event.preventDefault();
        const status = formText(new FormData(event.currentTarget), "status");
        if (await statusCommand.submit<Task>(path, { status }, data.lock_version)) reload();
      }}>
        <label>任务状态<select name="status" key={data.lock_version} defaultValue={data.status}><option value="open">进行中</option><option value="in_review">待审核</option><option value="closed">已关闭</option></select></label>
        <Button className="ciw-secondary" disabled={statusCommand.pending}>保存状态</Button>
      </form>
      {statusCommand.error !== undefined && <ErrorNotice error={statusCommand.error} onRetry={reload} />}
    </Section>
    <Section title="验证记录">
      <DataView state={results} onRetry={reload}>{({ data: entries, next_cursor }) => <>
        {entries.length ? <ul className="ciw-observations">{entries.map((r) => <li key={r.id}>
          <strong>{time(r.observed_at)}</strong><Definition values={[
            ["方法", <Badge value={r.method_kind} />], ["结果", <Badge value={r.outcome} />], ["环境", r.environment_summary],
            ["证据摘要", r.evidence_summary], ["记录人", r.recorded_by], ...(r.supersedes_id ? [["更正记录", r.supersedes_id] as [string, string]] : []),
          ]} />
          {data.status !== "closed" && <button type="button" className="ciw-text-link" onClick={() => setCorrection(r.id)}>更正此条</button>}
        </li>)}</ul> : <Empty>暂无验证记录。</Empty>}
        <ListPager next={next_cursor} {...pager} />
      </>}</DataView>
    </Section>
    {data.status !== "closed" && <Section title={correction ? "更正验证记录" : "追加验证记录"}>
      {correction && <p>所选记录 <code>{correction}</code> <button className="ciw-text-link" onClick={() => setCorrection("")}>取消更正</button></p>}
      <form className="ciw-form" onSubmit={add}>
        <label>导入离线清单核查结果<input type="file" accept=".json,application/json" onChange={importInventory} /></label>
        {importMessage && <p role="status">{importMessage}</p>}
        <label>验证方法<select name="method"><option value="patch">补丁核查</option><option value="configuration">配置核查</option><option value="inventory">资产盘点</option></select></label>
        <label>观察时间<input name="observed" type="datetime-local" step="1" onChange={() => setImportedTime("")} required /></label>
        <label>环境摘要<textarea required name="environment" maxLength={1800} /></label>
        <label>验证结果<select name="outcome"><option value="inconclusive">证据不足</option><option value="confirmed">已确认</option><option value="failed">未通过</option></select></label>
        <label>证据摘要<textarea required name="evidence" maxLength={2400} /></label>
        <Button className="ciw-primary" disabled={command.pending}>保存记录</Button>
        {command.error !== undefined && <ErrorNotice error={command.error} />}
      </form>
    </Section>}
  </>}</DataView>;
}
