import { useState } from "react";
import type { FormEvent } from "react";
import { Button } from "../components/button";
import { formText } from "./commands";
import type { DisclosureEvidence } from "./contracts";
import { AdvisoryLink, DisclosureCell, DisclosureDetails } from "./editions";
import { DataView, Definition, Empty, Section, queryString, time, useData } from "./shared";
import { CatalogPager, useCatalogPagination } from "./catalog-pagination";

type Bulletin = { native_id: string; title: string; source_key: string; canonical_url: string; cve_id: string | null;
  published_at: string | null; fetched_at: string; snapshot_id: string; disclosure_evidence: DisclosureEvidence[] };
type Detail = Bulletin & { history: Bulletin[] };


export function ChinaView() {
  const [filters, setFilters] = useState({ q: "", source: "" });
  const [refresh, setRefresh] = useState(0);
  const pager = useCatalogPagination();
  const state = useData<Bulletin[]>(`/china/advisories${queryString({ ...filters, ...pager.query })}`, refresh);
  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setFilters({ q: formText(fields, "q"), source: formText(fields, "source") });
    pager.setPage(1);
  }
  return <>
    <form className="ciw-filters" onSubmit={filter}>
      <label>检索中国公告<input type="search" name="q" maxLength={120} placeholder="原生编号、CVE 或公告标题" /></label>
      <label>编号体系<select name="source"><option value="">全部</option><option value="cnvd">CNVD</option><option value="cnnvd">CNNVD</option></select></label>
      <Button className="ciw-primary">查询</Button>
    </form>
    <DataView state={state} onRetry={() => setRefresh((n) => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table">
        <thead><tr><th>中国漏洞编号</th><th>CVE 映射</th><th>PoC/EXP</th><th>公告来源</th><th>发布日期</th></tr></thead>
        <tbody>{data.map((row) => <tr key={row.native_id}>
          <td><a className="ciw-id" href={`#/vulnerabilities/china/${encodeURIComponent(row.native_id)}`}>{row.native_id}</a>
            <span className="ciw-cell-description">{row.title}</span></td>
          <td>{row.cve_id ?? "来源未列 CVE"}</td><td><DisclosureCell items={row.disclosure_evidence} /></td>
          <td><AdvisoryLink source={row.source_key} url={row.canonical_url} /></td><td>{row.published_at ?? "暂无"}</td>
        </tr>)}</tbody></table></div>
        : <Empty>{filters.q || filters.source ? "没有符合筛选条件的中国公告。" : "暂无已导入的中国漏洞公告。"}</Empty>}
      {pagination && <CatalogPager metadata={pagination} setPage={pager.setPage} setSize={pager.setSize} />}
    </>}</DataView>
  </>;
}

export function ChinaDetail({ id }: { id: string }) {
  const [refresh, setRefresh] = useState(0);
  const state = useData<Detail>("/china/advisories/" + encodeURIComponent(id), refresh);
  return <DataView state={state} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) => <>
    <Section title={data.title}><Definition values={[
      ["中国漏洞编号", data.native_id], ["CVE 映射", data.cve_id ?? "来源未列 CVE"],
      ["公告来源", <AdvisoryLink source={data.source_key} url={data.canonical_url} />],
      ["发布日期", data.published_at], ["本地采集", time(data.fetched_at)],
    ]} /></Section>
    <DisclosureDetails items={data.disclosure_evidence} />
    <Section title="来源历史">
      <div className="ciw-table-wrap"><table className="ciw-table"><thead><tr><th>采集时间</th><th>标题</th><th>公告标注的 CVE</th><th>PoC/EXP</th><th>来源快照</th></tr></thead>
        <tbody>{data.history.map((row) => <tr key={row.snapshot_id}><td>{time(row.fetched_at)}</td><td>{row.title}</td><td>{row.cve_id ?? "来源未列 CVE"}</td>
          <td><DisclosureCell items={row.disclosure_evidence} /></td><td><a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(row.snapshot_id)}`}>查看快照</a></td></tr>)}</tbody>
      </table></div>
    </Section>
  </>}</DataView>;
}
