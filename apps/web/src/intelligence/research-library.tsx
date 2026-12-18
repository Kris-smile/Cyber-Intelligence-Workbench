import { useState } from "react";
import { Button } from "../components/button";
import { DocumentActions } from "./document-preview";
import { Badge, DataView, Empty, queryString, time, useData } from "./shared";

type Entry = {
  identifier: string; kind: "cve" | "china"; title: string | null; research_report_available: boolean;
  latest_task_id: string | null; task_count: number; result_count: number;
  latest_result: { method_kind: string; outcome: string; observed_at: string; task_id: string | null } | null;
};
type Library = { items: Entry[]; total: number; page: number; total_pages: number };

export function ResearchLibrary() {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [refresh, setRefresh] = useState(0);
  const state = useData<Library>("/research-library" + queryString({ q: query, page: String(page) }), refresh, true);
  return <>
    <form className="ciw-filters" onSubmit={event => {
      event.preventDefault();
      setQuery(String(new FormData(event.currentTarget).get("q") ?? "").trim());
      setPage(1);
    }}>
      <label>搜索研究档案<input name="q" type="search" maxLength={120} placeholder="漏洞编号、公告标题或任务标题" /></label>
      <Button className="ciw-primary">查询</Button>
    </form>
    <DataView state={state} onRetry={() => setRefresh(n => n + 1)}>{({ data }) => <>
      {data.items.length ? <>
        <p className="ciw-window">共 {data.total} 份漏洞研究档案 · 观察数已排除被更正的旧记录</p>
        <div className="ciw-table-wrap"><table className="ciw-table">
          <thead><tr><th>漏洞档案</th><th>核查任务</th><th>最近观察</th><th>研究资料</th></tr></thead>
          <tbody>{data.items.map(row => {
            const id = encodeURIComponent(row.identifier);
            const detail = "#/vulnerabilities/" + (row.kind === "china" ? "china/" : "") + id;
            const resource = "/api/v1/" + (row.kind === "china" ? "china/advisories/" : "vulnerabilities/") + id;
            return <tr key={row.identifier}>
            <td><a className="ciw-id" href={detail}>{row.identifier}</a>
              <span className="ciw-cell-description">{row.title}</span></td>
            <td>{row.latest_task_id && <a className="ciw-text-link" href={`#/research-tasks/${row.latest_task_id}`}>最近任务</a>}
              <span className="ciw-cell-description">{row.task_count} 项任务 · {row.result_count} 条有效观察</span></td>
            <td>{row.latest_result ? <><Badge value={row.latest_result.method_kind} /> <Badge value={row.latest_result.outcome} />
              <a className="ciw-cell-description ciw-text-link" href={row.latest_result.task_id ? `#/research-tasks/${row.latest_result.task_id}` : detail}>{time(row.latest_result.observed_at)}</a></> : "待核查"}</td>
            <td>{row.research_report_available
              ? <DocumentActions reportSource={detail} onReportInvalidated={() => setRefresh(n => n + 1)} href={resource + "/research-report.md"} title="研究报告" format="markdown" />
              : <a className="ciw-text-link" href={detail}>查看来源记录</a>}
              {row.kind === "cve" && <DocumentActions href={resource + "/inventory-rule"} title="资产清单规则" format="json" />}</td>
          </tr>; })}</tbody>
        </table></div>
      </> : <Empty>{query ? "没有符合条件的研究档案。" : "创建 CVE 核查任务或登记中国公告核查后，可在这里查阅档案。"}</Empty>}
      {data.total_pages > 1 && <nav className="ciw-pagination" aria-label="研究档案分页">
        <button className="ciw-secondary" disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>上一页</button>
        <span>第 {data.page} / {data.total_pages} 页</span>
        <button className="ciw-secondary" disabled={data.page >= data.total_pages} onClick={() => setPage(data.page + 1)}>下一页</button>
      </nav>}
    </>}</DataView>
  </>;
}
