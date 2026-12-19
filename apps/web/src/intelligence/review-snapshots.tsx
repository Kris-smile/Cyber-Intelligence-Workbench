import { useEffect, useState } from "react";

import { CatalogPager } from "./catalog-pagination";
import { readReviewLocation, reviewHref, reviewLabels, reviewParams, reviewSources, type ReviewLocation, type ReviewStatus } from "./review-location";
import { DataView, Empty, time, useData } from "./shared";
import { sourceNames } from "./sources";

type ReviewSnapshot = {
  source_key: string; external_key: string; snapshot_id: string; fetched_at: string; is_current: boolean;
  status: Exclude<ReviewStatus, "all">; review_version: number | null; checked_at: string | null; evidence_count: number | null;
};

export function ReviewSnapshots({ query }: { query: string }) {
  const view = readReviewLocation(query);
  const params = reviewParams(view);
  const [refresh, setRefresh] = useState(0);
  const state = useData<ReviewSnapshot[]>("/disclosure-reviews/snapshots?" + params, refresh);
  const actualPage = state.status === "ready" ? state.value.pagination?.page : undefined;
  useEffect(() => {
    const current = readReviewLocation(query);
    if (actualPage !== undefined && actualPage !== current.page) {
      window.location.replace(reviewHref({ ...current, page: actualPage }));
    }
  }, [query, actualPage]);
  params.set("from", "disclosure-reviews");

  function navigate(change: Partial<ReviewLocation>) {
    const current = readReviewLocation(window.location.hash.split("?")[1] ?? "");
    window.location.hash = reviewHref({ ...current, page: 1, ...change });
  }
  return <>
    <p className="ciw-reading">按公告快照统计，包含当前版本和历史版本。待核查包括首次核查和按新版解析器复核。</p>
    <div className="ciw-filters">
      <label>公告来源<select value={view.source} onChange={event => navigate({ source: event.target.value })}>
        <option value="">全部来源</option>
        {reviewSources.map(key => <option key={key} value={key}>{sourceNames[key]}</option>)}
      </select></label>
      <label>核查状态<select value={view.status} onChange={event => navigate({ status: event.target.value as ReviewStatus })}>
        {Object.entries(reviewLabels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
    </div>
    <DataView state={state} onRetry={() => setRefresh(n => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
        <thead><tr><th scope="col">公告编号</th><th scope="col">来源</th><th scope="col">核查状态</th>
          <th scope="col">采集时间</th><th scope="col">最近核查</th></tr></thead>
        <tbody>{data.map(row => <tr key={row.snapshot_id}>
          <td data-label="公告编号"><a className="ciw-id" href={`#/source-snapshots/${encodeURIComponent(row.snapshot_id)}?${params}`}
            aria-label={`查看 ${row.external_key} 的${row.is_current ? "当前" : "历史"}快照`}>{row.external_key}</a>
            <span className="ciw-cell-description">{row.is_current ? "当前快照" : "历史快照"}</span></td>
          <td data-label="来源">{sourceNames[row.source_key] ?? row.source_key}</td>
          <td data-label="核查状态">{row.status === "pending"
            ? (row.review_version === null ? "待首次核查" : "待新版复核") : reviewLabels[row.status]}
            {row.status === "with_evidence" && <span className="ciw-cell-description">{row.evidence_count} 条声明</span>}</td>
          <td data-label="采集时间">{time(row.fetched_at)}</td>
          <td data-label="最近核查">{row.checked_at ? time(row.checked_at) : "尚无核查记录"}
            {row.review_version !== null && <span className="ciw-cell-description">解析器 {row.review_version}</span>}</td>
        </tr>)}</tbody>
      </table></div> : <Empty>{view.status === "pending" ? "当前范围没有待核查快照。" : "没有符合筛选条件的快照。"}</Empty>}
      {pagination && <CatalogPager name="核查快照分页" metadata={pagination} unit="份快照"
        setPage={page => navigate({ page })} setSize={limit => navigate({ limit })} />}
    </>}</DataView>
  </>;
}
