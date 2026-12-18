export type PocCatalogLocation = { term: string; page: number; size: number; expanded?: string };

export function readCatalogLocation(query: string): PocCatalogLocation {
  const params = new URLSearchParams(query);
  const page = Number(params.get("page"));
  const size = Number(params.get("limit"));
  return {
    term: (params.get("q") ?? "").trim().slice(0, 120),
    page: Number.isSafeInteger(page) && page > 0 && page <= 2147483647 ? page : 1,
    size: [10, 25, 50, 100].includes(size) ? size : 25,
    expanded: params.get("expanded")?.slice(0, 32) || undefined,
  };
}

export function catalogParams(view: PocCatalogLocation) {
  const params = new URLSearchParams();
  if (view.term) params.set("q", view.term);
  params.set("page", String(view.page));
  params.set("limit", String(view.size));
  if (view.expanded) params.set("expanded", view.expanded);
  return params;
}

export function catalogHref(view: PocCatalogLocation) {
  return "#/public-artifacts?" + catalogParams(view);
}
