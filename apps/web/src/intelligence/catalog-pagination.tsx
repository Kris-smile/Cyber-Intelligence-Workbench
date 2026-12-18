import { Fragment, useState } from "react";
import type { FormEvent } from "react";
import type { PageMetadata } from "../api";

export function useCatalogPagination() {
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(25);
  return {
    query: { page: String(page), limit: String(size) },
    setPage,
    setSize(value: number) { setSize(value); setPage(1); },
  };
}

export function CatalogPager({ metadata, setPage, setSize, name = "漏洞目录分页", unit = "条" }: {
  metadata: PageMetadata;
  name?: string;
  unit?: string;
  setPage: (value: number) => void;
  setSize: (value: number) => void;
}) {
  const { page, page_size, total, total_pages } = metadata;
  const numbers = total_pages <= 7
    ? Array.from({ length: total_pages }, (_, index) => index + 1)
    : [...new Set([1, page - 1, page, page + 1, total_pages])]
        .filter((value) => value >= 1 && value <= total_pages).sort((a, b) => a - b);

  function jump(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = Number(new FormData(event.currentTarget).get("page"));
    if (Number.isInteger(target) && target >= 1 && target <= total_pages) setPage(target);
  }
  return <nav className="ciw-pagination ciw-catalog-pager" aria-label={name}>
    <span className="ciw-page-count" aria-live="polite">
      共 {total.toLocaleString("zh-CN")} {unit}{total_pages > 0 ? ` · 第 ${page} / ${total_pages} 页` : " · 0 页"}
    </span>
    <label>每页 <select aria-label="每页条数" value={page_size} onChange={(event) => setSize(Number(event.target.value))}>
      {[10, 25, 50, 100].map((size) => <option key={size} value={size}>{size} 条</option>)}
    </select></label>
    <button type="button" className="ciw-secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>上一页</button>
    {numbers.map((value, index) => <Fragment key={value}>
      {index > 0 && value > numbers[index - 1] + 1 && <span aria-hidden="true">…</span>}
      <button className="ciw-secondary" type="button" aria-current={value === page ? "page" : undefined}
        aria-label={`第 ${value} 页`} onClick={() => setPage(value)}>{value}</button>
    </Fragment>)}
    <button type="button" className="ciw-secondary" disabled={page >= total_pages} onClick={() => setPage(page + 1)}>下一页</button>
    {total_pages > 7 && <form onSubmit={jump}>
      <input name="page" type="number" required min={1} max={total_pages} aria-label="目标页码" />
      <button className="ciw-secondary">跳转</button>
    </form>}
  </nav>;
}
