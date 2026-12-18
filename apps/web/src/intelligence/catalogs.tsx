import { useState } from "react";
import type { FormEvent } from "react";

import { AdvisoryLink, DisclosureCell, PlatformReferences, ReviewLink, locationLabel } from "./editions";
import { CatalogPager, useCatalogPagination } from "./catalog-pagination";
import { Button } from "../components/button";
import type { AnalystObservation, Artifact, Component, DisclosureObservation, Vulnerability } from "./contracts";
import { Badge, DataView, Empty, ListPager, label, queryString, time, useData, usePagination } from "./shared";

type VulnerabilityFilters = { q: string; severity: string; lifecycle_status: string };
const emptyFilters: VulnerabilityFilters = { q: "", severity: "", lifecycle_status: "" };

export function VulnerabilitiesView() {
  const [filters, setFilters] = useState(emptyFilters);
  const [refresh, setRefresh] = useState(0);
  const pager = useCatalogPagination();
  const list = useData<Vulnerability[]>(`/vulnerabilities${queryString({ ...filters, ...pager.query })}`, refresh);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setFilters({
      q: String(fields.get("q") ?? "").trim(),
      severity: String(fields.get("severity") ?? ""),
      lifecycle_status: String(fields.get("lifecycle_status") ?? ""),
    });
    pager.setPage(1);
  }

  return (
    <>
      <form className="ciw-filters" onSubmit={search}>
        <label>检索 CVE <input type="search" name="q" maxLength={120} placeholder="CVE 编号或公告标题" /></label>
        <label>严重性 <select name="severity" defaultValue="">
          <option value="">全部</option>
          <option value="critical">严重</option>
          <option value="high">高危</option>
          <option value="medium">中危</option>
          <option value="low">低危</option>
          <option value="none">无</option>
          <option value="unknown">未知</option>
        </select></label>
        <label>CVE 状态 <select name="lifecycle_status" defaultValue="">
          <option value="">全部</option>
          <option value="published">已发布</option>
          <option value="reserved">已预留</option>
          <option value="rejected">已拒绝</option>
          <option value="unknown">未知</option>
        </select></label>
        <Button type="submit" className="ciw-primary">查询</Button>
      </form>
      <DataView state={list} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data, pagination }) => (
          <>
            <VulnerabilityTable rows={data} emptyText={
              Object.values(filters).some(Boolean) ? "没有符合筛选条件的 CVE。" : "暂无 CVE。同步来源后，已导入的记录会显示在这里。"
            } />
            {pagination && <CatalogPager metadata={pagination} setPage={pager.setPage} setSize={pager.setSize} />}
          </>
        )}
      </DataView>
    </>
  );
}

export function VulnerabilityTable({ rows, emptyText }: { rows: Vulnerability[]; emptyText: string }) {
  return rows.length ? (
    <div className="ciw-table-wrap">
      <table className="ciw-table ciw-cve-table ciw-mobile-table">
        <thead><tr><th scope="col">CVE</th><th scope="col">严重性</th>
          <th scope="col">优先级</th><th scope="col">PoC/EXP</th><th scope="col">CISA KEV</th><th scope="col">最近变更</th></tr></thead>
        <tbody>
          {rows.map((item) => (
            <tr key={item.cve_id}>
              <td data-label="CVE"><a className="ciw-id" href={`#/vulnerabilities/${encodeURIComponent(item.cve_id)}`}>{item.cve_id}</a>
                {item.title && <span className="ciw-cell-description">{item.title}</span>}</td>
              <td data-label="严重性"><Badge value={item.severity} /></td>
              <td data-label="优先级"><Badge value={item.priority} /></td>
              <td data-label="PoC/EXP"><DisclosureCell items={item.disclosure_evidence} check={item.disclosure_check} /></td>
              <td data-label="CISA KEV"><Badge value={item.kev_status} /></td>
              <td data-label="最近变更"><time dateTime={item.effective_at ?? undefined}>{time(item.effective_at)}</time></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : <Empty>{emptyText}</Empty>;
}

export function componentName(component: Pick<Component, "namespace" | "name" | "ecosystem">) {
  const separator = component.ecosystem.toLowerCase() === "maven" ? ":" : "/";
  return component.namespace ? [component.namespace, component.name].join(separator) : component.name;
}

export function ComponentsView() {
  const [filters, setFilters] = useState({ q: "", ecosystem: "" });
  const [refresh, setRefresh] = useState(0);
  const pagination = usePagination();
  const list = useData<Component[]>(`/components${queryString({ ...filters, cursor: pagination.cursor })}`, refresh);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setFilters({ q: String(fields.get("q") ?? "").trim(), ecosystem: String(fields.get("ecosystem") ?? "") });
    pagination.reset();
  }

  return (
    <>
      <form className="ciw-filters" onSubmit={search}>
        <label>检索组件 <input type="search" name="q" maxLength={120} placeholder="组件名或命名空间" /></label>
        <label>生态 <select name="ecosystem" defaultValue="">
          <option value="">全部</option><option value="maven">Maven</option><option value="composer">Composer</option>
        </select></label>
        <Button type="submit" className="ciw-primary">查询</Button>
      </form>
      <DataView state={list} onRetry={() => setRefresh((previous) => previous + 1)}>
        {({ data, next_cursor }) => (
          <>
            {data.length ? (
              <div className="ciw-table-wrap"><table className="ciw-table">
                <thead><tr><th scope="col">组件</th><th scope="col">生态</th><th scope="col">状态</th></tr></thead>
                <tbody>{data.map((component) => (
                  <tr key={component.id}>
                    <td><a className="ciw-id" href={`#/components/${encodeURIComponent(component.id)}`}>{componentName(component)}</a>
                      {component.purl && <span className="ciw-cell-description">{component.purl}</span>}</td>
                    <td>{component.ecosystem}</td>
                    <td><Badge value={component.status} />{component.watched && <span className="ciw-muted"> · 已关注</span>}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            ) : <Empty>{filters.q || filters.ecosystem ? "没有符合筛选条件的组件。" : "暂无已归一化的组件。"}</Empty>}
            <ListPager next={next_cursor} {...pagination} />
          </>
        )}
      </DataView>
    </>
  );
}

type HotspotWindow = {
  days: number; from: string; to: string;
  items: (Pick<Component, "name" | "namespace" | "ecosystem" | "watched"> & {
    component_id: string; cve_count: number; high_count: number;
  })[];
};

export function ComponentHotspots() {
  const [days, setDays] = useState(7);
  const [refresh, setRefresh] = useState(0);
  const state = useData<HotspotWindow>(`/component-hotspots?days=${days}`, refresh);
  return <>
    <div className="ciw-report-controls" role="group" aria-label="排行时间范围">
      {[7, 30].map(period => <button type="button" key={period} className="ciw-secondary"
        aria-pressed={days === period} onClick={() => setDays(period)}>最近 {period} 天</button>)}
    </div>
    <DataView state={state} onRetry={() => setRefresh(n => n + 1)}>{({ data }) => <>
      <p className="ciw-window">按关联 CVE 数排序，统计最近 {data.days} 天内修订的 CVE，每个组件最多计入同一 CVE 一次。</p>
      <p className="ciw-window ciw-muted">{time(data.from)} 至 {time(data.to)}</p>
      {data.items.length ? <div className="ciw-table-wrap"><table className="ciw-table">
        <thead><tr><th>组件</th><th>生态</th><th>关联 CVE</th><th>高危及严重</th><th>关注状态</th></tr></thead>
        <tbody>{data.items.map(item => <tr key={item.component_id}>
          <td><a className="ciw-id" href={`#/components/${encodeURIComponent(item.component_id)}`}>{componentName(item)}</a></td>
          <td>{item.ecosystem}</td><td>{item.cve_count}</td><td>{item.high_count}</td><td>{item.watched ? "已关注" : "未关注"}</td>
        </tr>)}</tbody>
      </table></div> : <Empty>该窗口内暂无关联到组件的有效 CVE 修订。</Empty>}
    </>}</DataView>
  </>;
}

type PublicPocRecord = {
  cve_id: string | null;
  catalog_cve: string | null;
  native_id: string | null;
  title: string | null;
  external_key: string;
  source_key: string;
  source_url: string | null;
  snapshot_id: string;
  fetched_at: string;
  checked_at: string | null;
  observations: ((DisclosureObservation & { attribution?: "source" }) | AnalystObservation)[];
};

function PublicPocRow({ item }: { item: PublicPocRecord }) {
  const exp = item.observations.filter(obs => obs.kind === "exp");
  const expStates = [...new Set(exp.map(obs => label(obs.status)))].join("、");
  const poc = item.observations.filter(obs => obs.kind === "poc");
  const pocStates = [...new Set(poc.map(obs => obs.status === "public" ? "已公开" : label(obs.status)))].join("、");
  const platforms = [...new Set(item.observations.flatMap(obs => obs.reference_platforms ?? []))];
  const locations = [...new Set(poc.map(obs => locationLabel(obs.evidence_location)))];
  return <tr>
    <td data-label="关联漏洞">
      {item.native_id && <a className="ciw-id" href={`#/vulnerabilities/china/${encodeURIComponent(item.native_id)}`}>{item.native_id}</a>}
      {item.cve_id && <div>{item.catalog_cve
        ? <a className="ciw-id" href={`#/vulnerabilities/${encodeURIComponent(item.catalog_cve)}`}>{item.cve_id}</a>
        : item.cve_id}</div>}
      {item.title && <span className="ciw-cell-description">{item.title}</span>}
      {!item.cve_id && <span className="ciw-cell-description">来源未列 CVE</span>}
    </td>
    <td data-label="本公告披露状态">PoC · {pocStates}<span className="ciw-cell-description">EXP · {expStates || "未见明确声明"}</span>
      {poc.some(obs => obs.attribution !== "analyst_review") && <span className="ciw-cell-description">公告声明</span>}
      {poc.map(obs => obs.attribution === "analyst_review" && <ReviewLink key={obs.review_id} observation={obs} />)}
    </td>
    <td data-label="来源公告"><AdvisoryLink source={item.source_key} url={item.source_url ?? ""} />
      <span className="ciw-cell-description">{item.external_key}</span>
      <PlatformReferences platforms={platforms} />
      <a className="ciw-cell-description ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}`}>查看来源快照</a>
    </td>
    <td data-label="最近核查">{item.checked_at ? time(item.checked_at) : "尚无核查时间"}
      <span className="ciw-cell-description">{locations.join("、")}</span>
      <span className="ciw-cell-description">采集于 {time(item.fetched_at)}</span>
    </td>
  </tr>;
}

export function ArtifactsView() {
  const [term, setTerm] = useState("");
  const [refresh, setRefresh] = useState(0);
  const pager = useCatalogPagination();
  const list = useData<PublicPocRecord[]>(`/public-artifacts/catalog${queryString({ q: term, ...pager.query })}`, refresh);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setTerm(String(new FormData(event.currentTarget).get("q") ?? "").trim());
    pager.setPage(1);
  }

  return <>
    <form className="ciw-filters" onSubmit={search}>
      <label>检索公开 PoC<input type="search" name="q" maxLength={120} placeholder="漏洞编号、公告编号或标题" /></label>
      <Button type="submit" className="ciw-primary">查询</Button>
    </form>
    <DataView state={list} onRetry={() => setRefresh(n => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
        <thead><tr><th scope="col">关联漏洞</th><th scope="col">本公告披露状态</th>
          <th scope="col">来源公告</th><th scope="col">最近核查</th></tr></thead>
        <tbody>{data.map(item =>
          <PublicPocRow key={`${item.snapshot_id}:${item.cve_id ?? item.native_id}`} item={item} />
        )}</tbody>
      </table></div> : <Empty>{term ? "没有匹配的公开 PoC 记录。" : "当前公告中暂无明确的公开 PoC 记录。"}</Empty>}
      {pagination && <CatalogPager metadata={pagination} setPage={pager.setPage} setSize={pager.setSize} name="公开 PoC 分页" />}
    </>}</DataView>
  </>;
}

export function ArtifactTable({ rows }: { rows: Artifact[] }) {
  return rows.length ? (
    <div className="ciw-table-wrap"><table className="ciw-table">
      <thead><tr><th scope="col">材料记录</th><th scope="col">披露状态</th>
        <th scope="col">可见性</th><th scope="col">最近观察</th></tr></thead>
      <tbody>{rows.map((item) => (
        <tr key={item.id}>
          <td><a className="ciw-id" href={`#/public-artifacts/${encodeURIComponent(item.id)}`}>{item.kind === "unknown" ? "类型未注明" : item.kind.toUpperCase()} · {item.id.slice(0, 8)}</a></td>
          <td><Badge value={item.disclosure_status} /></td>
          <td><Badge value={item.visibility} /></td>
          <td>{time(item.effective_at)}</td>
        </tr>
      ))}</tbody>
    </table></div>
  ) : <Empty>暂无公开材料观察记录。</Empty>;
}
