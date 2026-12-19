import { Fragment, useEffect, useState } from "react";
import type { FormEvent } from "react";

import { Button } from "../components/button";
import { CatalogPager } from "./catalog-pagination";
import type { AnalystObservation, DisclosureObservation } from "./contracts";
import { AdvisoryLink, PlatformReferences, ReviewLink, locationLabel, observationLabel } from "./editions";
import { catalogHref, catalogParams, readCatalogLocation, type PocCatalogLocation } from "./poc-catalog-location";
import { DataView, Empty, queryString, time, useData } from "./shared";

const apiPath = "/public-artifacts/catalog/vulnerabilities";

type CatalogEntry = {
  identifier: string; cve_id: string | null; catalog_cve: string | null; native_id: string | null;
  title: string | null; public_source_count: number; checked_at: string | null;
};
type Advisory = {
  external_key: string; source_key: string; source_title: string | null; source_url: string | null;
  native_id: string | null; snapshot_id: string; checked_at: string | null; fetched_at: string;
  observations: ((DisclosureObservation & { attribution?: "source" }) | AnalystObservation)[];
};

function AdvisorySources({ identifier, view }: { identifier: string; view: PocCatalogLocation }) {
  const [refresh, setRefresh] = useState(0);
  const list = useData<Advisory[]>(`${apiPath}/${encodeURIComponent(identifier)}/sources`, refresh);
  const params = catalogParams(view);
  params.set("from", "public-artifacts");
  return <DataView state={list} onRetry={() => setRefresh(n => n + 1)}>{({ data }) =>
    <ul className="ciw-poc-sources" aria-label={`${identifier} 的来源公告`}>{data.map(item =>
      <li key={item.snapshot_id}>
        <div><AdvisoryLink source={item.source_key} url={item.source_url} /> · {item.native_id
          ? <a href={`#/vulnerabilities/china/${encodeURIComponent(item.native_id)}`}>{item.native_id}</a>
          : item.external_key}</div>
        {item.source_title && <strong>{item.source_title}</strong>}
        <ul className="ciw-poc-statements">{item.observations.map((obs, index) =>
          <li key={index}>{observationLabel(obs)} · {obs.attribution === "analyst_review"
            ? <ReviewLink observation={obs} /> : "公告声明"}
            <span className="ciw-cell-description">{locationLabel(obs.evidence_location)}</span>
            <PlatformReferences platforms={obs.reference_platforms} />
          </li>)}
          {["poc", "exp"].filter(kind => !item.observations.some(obs => obs.kind === kind)).map(kind =>
            <li key={kind}>{kind === "poc" ? "PoC" : "EXP"} · {item.checked_at ? "未见明确声明" : "待核查"}</li>)}
        </ul>
        <div className="ciw-cell-description">{item.checked_at ? `核查于 ${time(item.checked_at)}` : "尚无核查时间"} · 采集于 {time(item.fetched_at)}</div>
        <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}?${params}`}>查看来源快照</a>
      </li>)}</ul>
  }</DataView>;
}

function PublicCatalog({ view }: { view: PocCatalogLocation }) {
  const { term, page, size, expanded } = view;
  const [refresh, setRefresh] = useState(0);
  const list = useData<CatalogEntry[]>(apiPath + queryString({ q: term, page: String(page), limit: String(size) }), refresh);
  const effectivePage = list.status === "ready" ? list.value.pagination?.page : undefined;
  useEffect(() => {
    if (effectivePage !== undefined && page !== effectivePage) {
      window.location.replace(catalogHref({ term, page: effectivePage, size }));
    }
  }, [effectivePage, page, term, size]);

  function navigate(next: Partial<PocCatalogLocation>) {
    // A second control can be used before React processes the previous hashchange.
    const current = readCatalogLocation(window.location.hash.split("?")[1] ?? "");
    window.location.hash = catalogHref({ ...current, expanded: undefined, ...next });
  }
  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    navigate({ term: String(new FormData(event.currentTarget).get("q") ?? "").trim(), page: 1 });
  }

  return <>
    <form className="ciw-filters" onSubmit={search}>
      <label>检索公开 PoC<input key={term} defaultValue={term} type="search" name="q" maxLength={120}
        placeholder="漏洞编号、公告编号或标题" /></label>
      <Button type="submit" className="ciw-primary">查询</Button>
    </form>
    <DataView state={list} onRetry={() => setRefresh(n => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table ciw-poc-catalog">
        <thead><tr><th scope="col">漏洞</th><th scope="col">明确公开 PoC 的公告</th><th scope="col">最近核查</th><th scope="col">来源</th></tr></thead>
        <tbody>{data.map(item => {
          const open = expanded === item.identifier;
          const href = item.catalog_cve ? "#/vulnerabilities/" + encodeURIComponent(item.catalog_cve)
            : item.native_id ? "#/vulnerabilities/china/" + encodeURIComponent(item.native_id) : undefined;
          return <Fragment key={item.identifier}><tr>
            <td data-label="漏洞">{href ? <a className="ciw-id" href={href}>{item.identifier}</a> : item.identifier}
              <span className="ciw-cell-description">{item.title || "来源未提供标题"}</span>
              {!item.cve_id && <span className="ciw-cell-description">来源未列 CVE</span>}
            </td>
            <td data-label="明确公开 PoC 的公告">{item.public_source_count} 份</td>
            <td data-label="最近核查">{time(item.checked_at)}</td>
            <td data-label="来源"><button className="ciw-secondary" type="button" aria-expanded={open}
              aria-label={`${open ? "收起" : "展开"} ${item.identifier} 的来源公告`}
              onClick={() => navigate({ expanded: open ? undefined : item.identifier })}>{open ? "收起来源" : "展开来源"}</button></td>
          </tr>{open && <tr><td colSpan={4}><AdvisorySources identifier={item.identifier} view={view} /></td></tr>}</Fragment>;
        })}</tbody>
      </table></div> : <Empty>{term ? "没有匹配的公开 PoC 记录。" : "当前公告中暂无明确的公开 PoC 记录。"}</Empty>}
      {pagination && <CatalogPager metadata={pagination} setPage={value => navigate({ page: value })}
        setSize={value => navigate({ size: value, page: 1 })} name="公开 PoC 分页" unit="个漏洞" />}
    </>}</DataView>
  </>;
}

type Mention = { cve_id: string; source_key: string; external_key: string; snapshot_id: string;
  checked_at: string | null; source_url: string | null; observation: DisclosureObservation };

function Mentions({ view }: { view: PocCatalogLocation }) {
  const { term, page, size, kind } = view;
  const [refresh, setRefresh] = useState(0);
  const path = "/public-artifacts/mentions" + queryString({ q: term, kind: kind || "", page: String(page), limit: String(size) });
  const list = useData<Mention[]>(path, refresh);
  const effectivePage = list.status === "ready" ? list.value.pagination?.page : undefined;
  useEffect(() => {
    if (effectivePage !== undefined && effectivePage !== page) {
      window.location.replace(catalogHref({ term, mentions: true, kind, size, page: effectivePage }));
    }
  }, [term, page, kind, size, effectivePage]);
  function navigate(next: Partial<PocCatalogLocation>) {
    const current = readCatalogLocation(window.location.hash.split("?")[1] ?? "");
    window.location.hash = catalogHref({ ...current, page: 1, ...next });
  }
  const back = catalogParams(view);
  back.set("from", "public-artifacts");
  return <>
    <p className="ciw-reading">当前国际公告引用中提及的材料。每条声明保留报告公告和核查快照，公开状态待确认。</p>
    <form className="ciw-filters" onSubmit={event => {
      event.preventDefault();
      navigate({ term: String(new FormData(event.currentTarget).get("q") ?? "").trim() });
    }}>
      <label>检索公告提及<input key={term} name="q" type="search" defaultValue={term} maxLength={120} placeholder="CVE 或公告编号" /></label>
      <label>材料类型<select value={kind ?? ""} onChange={e => navigate({ kind: e.target.value })}>
        <option value="">全部类型</option><option value="poc">PoC</option><option value="exp">EXP</option><option value="unknown">类型未注明</option>
      </select></label>
      <Button type="submit" className="ciw-primary">查询</Button>
    </form>
    <DataView state={list} onRetry={() => setRefresh(n => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
        <thead><tr><th scope="col">漏洞</th><th scope="col">公告提及</th><th scope="col">报告公告</th><th scope="col">核查记录</th></tr></thead>
        <tbody>{data.map(row => <tr key={[row.cve_id, row.snapshot_id, row.observation.kind, row.observation.evidence_location].join(":")}>
          <td data-label="漏洞"><a className="ciw-id" href={`#/vulnerabilities/${encodeURIComponent(row.cve_id)}`}>{row.cve_id}</a></td>
          <td data-label="公告提及">{observationLabel(row.observation)}<PlatformReferences platforms={row.observation.reference_platforms} /></td>
          <td data-label="报告公告"><AdvisoryLink url={row.source_url} source={row.source_key} />
            <span className="ciw-cell-description">{row.external_key} · {locationLabel(row.observation.evidence_location)}</span></td>
          <td data-label="核查记录"><a href={`#/source-snapshots/${encodeURIComponent(row.snapshot_id)}?${back}`}>查看来源快照</a>
            <span className="ciw-cell-description">{time(row.checked_at)}</span></td>
        </tr>)}</tbody></table></div> : <Empty>当前条件下没有公告提及记录。</Empty>}
      {pagination && <CatalogPager name="公告提及分页" unit="条声明" metadata={pagination}
        setPage={value => navigate({ page: value })} setSize={value => navigate({ size: value })} />}
    </>}</DataView>
  </>;
}

export function ArtifactsView({ query }: { query: string }) {
  const view = readCatalogLocation(query);
  return <>
    <nav className="ciw-editions" aria-label="材料披露状态">
      <a href="#/public-artifacts" aria-current={view.mentions ? undefined : "page"}>已公开 PoC</a>
      <a href="#/public-artifacts?view=mentions" aria-current={view.mentions ? "page" : undefined}>公告提及</a>
    </nav>
    {view.mentions ? <Mentions view={view} /> : <PublicCatalog view={view} />}
  </>;
}
