import { useState } from "react";
import type { FormEvent } from "react";
import { CatalogPager } from "./catalog-pagination";
import { DocumentActions } from "./document-preview";
import { DataView, Empty, useData } from "./shared";

export function DigestArchives() {
  const [dateInput, setDateInput] = useState("");
  const [date, setDate] = useState("");
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(25);
  const [refresh, setRefresh] = useState(0);
  const params = new URLSearchParams({ page: String(page), limit: String(limit) });
  if (date) params.set("date", date);
  const state = useData<string[]>("/research-digest/archives?" + params, refresh);

  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPage(1);
    setDate(dateInput);
  }
  return <>
    <p className="ciw-reading">按工作区日期查看当日保存的 48 小时精选。预览与下载均取自归档文件。</p>
    <form className="ciw-filters" onSubmit={filter}>
      <label>归档日期<input type="date" value={dateInput} onChange={event => setDateInput(event.target.value)} /></label>
      <button className="ciw-secondary" type="submit">查询</button>
      {(date || dateInput) && <button className="ciw-secondary" type="button" onClick={() => {
        setDateInput(""); setDate(""); setPage(1);
      }}>清除日期</button>}
    </form>
    <DataView state={state} onRetry={() => setRefresh(n => n + 1)}>{({ data, pagination }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
        <thead><tr><th scope="col">归档日期</th><th scope="col">精选原文</th></tr></thead>
        <tbody>{data.map(day => <tr key={day}>
          <td data-label="归档日期"><time dateTime={day}>{day}</time></td>
          <td data-label="精选原文"><DocumentActions title={day + " 精选"} format="markdown"
            href={"/api/v1/research-digest/archives/" + encodeURIComponent(day) + ".md"} /></td>
        </tr>)}</tbody>
      </table></div> : <Empty>{date ? `${date} 没有精选归档。` : "暂无精选归档。启用日报日程后，系统会在工作区设定的时间保存当天精选。"}</Empty>}
      {pagination && <CatalogPager name="精选归档分页" metadata={pagination} unit="份归档" setPage={setPage}
        setSize={size => { setLimit(size); setPage(1); }} />}
    </>}</DataView>
  </>;
}
