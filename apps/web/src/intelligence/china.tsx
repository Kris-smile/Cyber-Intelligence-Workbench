import { useState } from "react";
import type { FormEvent } from "react";
import { ApiError, type Session } from "../api";
import { Button } from "../components/button";
import { formText, useCommand } from "./commands";
import { ObservationFields } from "./observation-fields";
import type { DisclosureCheck, DisclosureEvidence, PendingReportReview } from "./contracts";
import { AdvisoryLink, DisclosureCell, ReportDisclosure } from "./editions";
import { Badge, DataView, Definition, Empty, ErrorNotice, Section, queryString, time, useData } from "./shared";
import { CatalogPager, useCatalogPagination } from "./catalog-pagination";

type Bulletin = { native_id: string; title: string; source_key: string; canonical_url: string; cve_id: string | null;
  disclosure_check?: DisclosureCheck; published_at: string | null; fetched_at: string; snapshot_id: string; disclosure_evidence: DisclosureEvidence[] };
type Detail = Bulletin & { history: Bulletin[]; research_report_available: boolean;
  report_evidence: DisclosureEvidence[]; report_check: DisclosureCheck; pending_report_review?: PendingReportReview | null };
type LocalObservation = { id: string; snapshot_id: string; recorded_by: string; observed_at: string;
  method_kind: string; outcome: string; environment_summary: string; evidence_summary: string };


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
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
        <thead><tr><th>中国漏洞编号</th><th>CVE 映射</th><th>PoC/EXP</th><th>公告来源</th><th>发布日期</th></tr></thead>
        <tbody>{data.map((row) => <tr key={row.native_id}>
          <td data-label="中国漏洞编号"><a className="ciw-id" href={`#/vulnerabilities/china/${encodeURIComponent(row.native_id)}`}>{row.native_id}</a>
            <span className="ciw-cell-description">{row.title}</span></td>
          <td data-label="CVE 映射">{row.cve_id ?? "来源未列 CVE"}</td><td data-label="PoC/EXP"><DisclosureCell items={row.disclosure_evidence} check={row.disclosure_check} /></td>
          <td data-label="公告来源"><AdvisoryLink source={row.source_key} url={row.canonical_url} /></td><td data-label="发布日期">{row.published_at ?? "暂无"}</td>
        </tr>)}</tbody></table></div>
        : <Empty>{filters.q || filters.source ? "没有符合筛选条件的中国公告。" : "暂无已导入的中国漏洞公告。"}</Empty>}
      {pagination && <CatalogPager metadata={pagination} setPage={pager.setPage} setSize={pager.setSize} />}
    </>}</DataView>
  </>;
}

function BulletinObservations({ bulletin, session, refreshBulletin }: {
  bulletin: Bulletin; session: Session; refreshBulletin: () => void;
}) {
  const path = "/china/advisories/" + encodeURIComponent(bulletin.native_id) + "/observations";
  const [refresh, setRefresh] = useState(0);
  const observations = useData<LocalObservation[]>(path, refresh);
  const command = useCommand(session);
  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const saved = await command.submit<LocalObservation>(path, {
      snapshot_id: bulletin.snapshot_id, method_kind: formText(values, "method"),
      observed_at: new Date(formText(values, "observed")).toISOString(), outcome: formText(values, "outcome"),
      evidence_summary: formText(values, "evidence"), environment_summary: formText(values, "environment"),
    });
    if (saved) { form.reset(); setRefresh(n => n + 1); }
  }
  return <Section title="公告核查记录">
    <DataView state={observations} onRetry={() => setRefresh(n => n + 1)}>{({ data }) =>
      data.length ? <ul className="ciw-observations">{data.map(row => <li key={row.id}>
        <strong>{time(row.observed_at)}</strong><Definition values={[
          ["方法", <Badge value={row.method_kind} />], ["结果", <Badge value={row.outcome} />],
          ["环境", row.environment_summary], ["证据摘要", row.evidence_summary], ["记录人", row.recorded_by],
          ["依据", <a href={`#/source-snapshots/${encodeURIComponent(row.snapshot_id)}`}>查看当时的公告快照</a>],
        ]} />
      </li>)}</ul> : <Empty>此公告暂无本地核查记录。</Empty>
    }</DataView>
    <details className="ciw-expand"><summary>登记公告核查</summary>
      <form className="ciw-form" onSubmit={add}>
        <ObservationFields />
        <Button className="ciw-primary" disabled={command.pending}>保存核查记录</Button>
        {command.error instanceof ApiError && command.error.status === 409
          ? <p role="alert">请刷新并核对当前公告版本，再登记观察。
              <button className="ciw-text-link" type="button" onClick={refreshBulletin}>刷新公告</button></p>
          : command.error !== undefined && <ErrorNotice error={command.error} />}
      </form>
    </details>
  </Section>;
}

export function ChinaDetail({ id, session }: { id: string; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const state = useData<Detail>("/china/advisories/" + encodeURIComponent(id), refresh, true);
  return <DataView state={state} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) => <>
    <Section title={data.title}><Definition values={[
      ["中国漏洞编号", data.native_id], ["CVE 映射", data.cve_id ?? "来源未列 CVE"],
      ["公告来源", <AdvisoryLink source={data.source_key} url={data.canonical_url} />],
      ["发布日期", data.published_at], ["本地采集", time(data.fetched_at)],
    ]} />
    </Section>
    <ReportDisclosure onInvalidated={() => setRefresh(n => n + 1)} sourceHref={`#/vulnerabilities/china/${encodeURIComponent(id)}`} items={data.report_evidence ?? data.disclosure_evidence} check={data.report_check ?? data.disclosure_check}
      available={data.research_report_available} pending={data.pending_report_review} nativeSnapshot={data.snapshot_id} linkedCve={data.cve_id}
      href={`/api/v1/china/advisories/${encodeURIComponent(data.native_id)}/research-report.md`} />
    <BulletinObservations bulletin={data} session={session} refreshBulletin={() => setRefresh(n => n + 1)} />
    <Section title="来源历史">
      <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table"><thead><tr><th>采集时间</th><th>标题</th><th>公告标注的 CVE</th><th>PoC/EXP</th><th>来源快照</th></tr></thead>
        <tbody>{data.history.map((row) => <tr key={row.snapshot_id}><td data-label="采集时间">{time(row.fetched_at)}</td><td data-label="标题">{row.title}</td><td data-label="公告标注的 CVE">{row.cve_id ?? "来源未列 CVE"}</td>
          <td data-label="PoC/EXP"><DisclosureCell items={row.disclosure_evidence} check={row.disclosure_check} /></td><td data-label="来源快照"><a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(row.snapshot_id)}`}>查看快照</a></td></tr>)}</tbody>
      </table></div>
    </Section>
  </>}</DataView>;
}
