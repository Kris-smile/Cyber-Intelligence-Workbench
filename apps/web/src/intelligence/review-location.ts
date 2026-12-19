export const reviewSources = ["cve_program", "nvd", "github_advisory", "osv", "cnvd", "cnnvd"];
export const reviewLabels = { pending: "待核查", with_evidence: "有披露声明", without_evidence: "未见披露声明", all: "全部状态" };
export type ReviewStatus = keyof typeof reviewLabels;
export type ReviewLocation = { source: string; status: ReviewStatus; page: number; limit: number };

export function readReviewLocation(query: string): ReviewLocation {
  const params = new URLSearchParams(query);
  const source = params.get("source") ?? "";
  const status = params.get("status") ?? "pending";
  const page = Number(params.get("page"));
  const limit = Number(params.get("limit"));
  return { source: reviewSources.includes(source) ? source : "",
    status: Object.hasOwn(reviewLabels, status) ? status as ReviewStatus : "pending",
    page: Number.isSafeInteger(page) && page > 0 ? page : 1, limit: [10, 25, 50, 100].includes(limit) ? limit : 25 };
}

export function reviewParams(view: ReviewLocation) {
  const params = new URLSearchParams();
  if (view.source) params.set("source", view.source);
  params.set("status", view.status);
  params.set("page", String(view.page));
  params.set("limit", String(view.limit));
  return params;
}

export function reviewHref(view: ReviewLocation) {
  return "#/sources/reviews?" + reviewParams(view);
}
