import { expect, test } from "@playwright/test";

const source = {
  key: "cve_program",
  enabled: true,
  last_success_at: null,
  next_due_at: null,
  latest_job: null,
};
const windowStart = "2026-01-01T00:00:00Z";
const windowEnd = "2026-01-02T00:00:00Z";

// Browser fixtures use synthetic data and exercise the public workbench contract.
test("administrator sees an empty workbench, follows a sync job and filters the catalog", async ({ page }) => {
  let submitted = false;
  let finished = false;
  const batch = { id: "synthetic-job", state: "succeeded", attempt_count: 1,
    result_ref: { pages: 12, records: 120, complete: false, saved_at: windowEnd } };
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    switch (url.pathname) {
      case "/api/v1/session":
        await route.fulfill({ json: { data: {
          user: { id: "test-admin", login: "fixture", role: "admin" },
          csrf_token: "fixture-csrf",
        } } });
        break;
      case "/api/v1/dashboard":
        await route.fulfill({ json: { data: {
          date: "2026-01-01", timezone: "UTC", pending_reviews: 0, new_poc_evidence: [], remediation_queue: [],
          metrics: { new_cves: null, high_risk_cves: null, new_poc_disclosures: null, open_research_tasks: 0 },
          window_start: windowStart, window_end: windowEnd, new_cves: 0, updated_cves: 0,
          watched_matches: 0, watch_configured: false, kev_listed: 0, recent: [], sources: [source],
        } } });
        break;
      case "/api/v1/sources":
        await route.fulfill({ json: { data: [submitted
          ? { ...source, last_success_at: windowStart, latest_job: finished ? batch : { id: batch.id, state: "queued" } } : source] } });
        break;
      case "/api/v1/disclosure-reviews/coverage":
        await route.fulfill({ json: { data: [{ source_key: source.key, reviewed_snapshots: 4,
          total_snapshots: 7, pending_snapshots: 3, with_evidence: 1, without_evidence: 3,
          last_reviewed_at: windowEnd, parser_version: "fixture-v1" }] } });
        break;
      case "/api/v1/disclosure-reviews/snapshots":
        expect(url.searchParams.get("source")).toBe(source.key);
        expect(url.searchParams.get("status")).toBe("pending");
        await route.fulfill({ json: { data: [1, 2, 3].map(n => ({
          source_key: source.key, external_key: `fixture-advisory-${n}`, snapshot_id: `fixture-snapshot-${n}`,
          fetched_at: windowEnd, is_current: true, status: "pending", review_version: null,
          checked_at: null, evidence_count: null,
        })), pagination: { page: 1, total_pages: 1, total: 3, page_size: 25 } } });
        break;
      case "/api/v1/source-snapshots/fixture-snapshot-1":
        await route.fulfill({ json: { data: { id: "fixture-snapshot-1", external_key: "fixture-advisory-1",
          source_key: source.key, fetched_at: windowEnd, disclosure_review: null } } });
        break;
      case "/api/v1/sources/cve_program/sync":
        expect(route.request().method()).toBe("POST");
        expect(route.request().headers()["x-csrf-token"]).toBe("fixture-csrf");
        expect(route.request().headers()["idempotency-key"]).toMatch(/^[a-f0-9-]{36}$/);
        submitted = true;
        await route.fulfill({ status: 202, json: { data: { job_id: "synthetic-job" } } });
        break;
      case "/api/v1/jobs/synthetic-job":
        finished = true;
        await route.fulfill({ json: { data: batch } });
        break;
      case "/api/v1/vulnerabilities":
        await route.fulfill({ json: { data: [], next_cursor: null } });
        break;
      default:
        await route.fulfill({ status: 404 });
    }
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "总览仪表盘" })).toBeVisible();
  await expect(page.getByRole("link", { name: /^新增漏洞/ })).toContainText("—");
  await expect(page.getByRole("link", { name: /^待核查任务/ })).toContainText("0");
  await expect(page.getByText("尚无已导入的 CVE。")).toBeVisible();
  await page.getByRole("link", { name: "查看数据来源" }).click();
  await expect(page.getByRole("heading", { name: "本地披露核查覆盖" })).toBeVisible();
  const coverage = page.getByRole("row").filter({ hasText: "fixture-v1" });
  await expect(coverage).toContainText("4 / 7");
  await coverage.getByRole("link", { name: /待核查 3 份/ }).click();
  await expect(page.getByRole("navigation", { name: "核查快照分页" })).toContainText("共 3 份快照");
  await page.getByRole("link", { name: "查看 fixture-advisory-1 的当前快照" }).click();
  await expect(page.getByRole("heading", { name: "快照披露核查" })).toBeVisible();
  await page.getByRole("link", { name: "披露核查快照" }).click();
  await expect(page.getByLabel("公告来源")).toHaveValue(source.key);
  await expect(page.getByLabel("核查状态")).toHaveValue("pending");
  await page.locator("main").getByRole("link", { name: "自动化工作流" }).click();
  await page.getByRole("button", { name: "立即同步" }).click();
  await expect(page.getByRole("status")).toContainText("本轮待续采");
  await expect(page.getByRole("status")).toContainText("120 条记录");
  await expect(page.getByRole("button", { name: "继续同步" })).toBeEnabled();

  await page.getByRole("link", { name: "漏洞情报" }).click();
  await expect(page.getByText("暂无 CVE。同步来源后，已导入的记录会显示在这里。")).toBeVisible();
  await page.getByRole("searchbox", { name: "检索 CVE" }).fill("synthetic fixture");
  await page.getByRole("combobox", { name: "严重性" }).selectOption("high");
  const filtered = page.waitForRequest((request) => {
    const url = new URL(request.url());
    return url.pathname === "/api/v1/vulnerabilities"
      && url.searchParams.get("q") === "synthetic fixture"
      && url.searchParams.get("severity") === "high";
  });
  await page.getByRole("button", { name: "查询" }).click();
  await filtered;
  await expect(page.getByText("没有符合筛选条件的 CVE。")).toBeVisible();
});

test("CVE detail traces a selected claim and a disagreement to their snapshots", async ({ page }) => {
  // Synthetic values are scoped to route fixtures and never seed the application.
  const summary = { cve_id: "synthetic-cve", title: "Synthetic advisory", lifecycle_status: "published" };
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const responses: Record<string, unknown> = {
      "/api/v1/session": { user: { id: "fixture-user", login: "fixture", role: "analyst" }, csrf_token: "fixture-csrf" },
      "/api/v1/vulnerabilities/synthetic-cve": {
        ...summary, ranges: [], artifacts: [],
        disclosure_evidence: [{ kind: "unknown", status: "reported", source_key: "cve_program",
          source_url: "https://www.cve.org/CVERecord?id=TEST-FIXTURE", snapshot_id: "fixture-snapshot-a",
          fetched_at: windowStart, checked_at: windowEnd, parser_version: "fixture-v1", evidence_location: "cna_references" }],
        field_provenance: { fields: { title: "selected" }, conflicts: { title: ["alternative"] } },
        claims: [
          { id: "selected", field: "title", action: "assert", snapshot_id: "fixture-snapshot-a",
            source_key: "cve_program", value: "Synthetic selected text", fetched_at: windowStart },
          { id: "alternative", field: "title", action: "assert", snapshot_id: "fixture-snapshot-b",
            source_key: "github_advisory", value: "Synthetic disputed text", fetched_at: windowStart },
          { id: "previous-disclosure", field: "public_disclosure_link", action: "assert", snapshot_id: "fixture-previous",
            source_key: "cve_program", value: { kind: "unknown", status: "withdrawn" }, fetched_at: windowStart },
        ],
      },
      "/api/v1/vulnerabilities/synthetic-cve/revisions": [],
      "/api/v1/source-snapshots/fixture-snapshot-b": {
        id: "fixture-snapshot-b", source_key: "github_advisory", fetched_at: windowStart,
        sha256: "fixture-hash", byte_size: 42,
      },
    };
    if (Object.hasOwn(responses, path)) await route.fulfill({ json: { data: responses[path] } });
    else await route.fulfill({ status: 404 });
  });

  await page.goto("/#/vulnerabilities/synthetic-cve");
  await expect(page.getByRole("heading", { name: "Synthetic advisory" })).toBeVisible();
  const disclosure = page.getByRole("row").filter({ hasText: "CNA 引用栏目" });
  await expect(disclosure).toContainText("类型未注明 · 已报告");
  await expect(disclosure).toContainText("fixture-v1");
  await expect(disclosure.getByRole("link", { name: "查看快照" })).toHaveAttribute("href", "#/source-snapshots/fixture-snapshot-a");
  await expect(page.getByRole("row", { name: /关联披露声明/ })).toContainText("类型未注明 · 已撤回");
  await expect(page.getByRole("row").filter({ hasText: "Synthetic selected text" })).toContainText("当前采用");
  const alternative = page.getByRole("row").filter({ hasText: "Synthetic disputed text" });
  await expect(alternative).toContainText("来源分歧");
  await alternative.getByRole("link", { name: "github_advisory" }).click();
  await expect(page.getByRole("heading", { name: "来源快照" })).toBeVisible();
  await expect(page.getByText("fixture-hash")).toBeVisible();
});

test("priority queue shows local evidence and opens an existing or prefilled assessment", async ({ page }) => {
  const cve = "CVE-2000-0001";
  const secondCve = "CVE-2000-0002";
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/session") return route.fulfill({ json: { data: {
      user: { id: "analyst", login: "fixture", role: "analyst" }, csrf_token: "token",
    } } });
    if (path === "/api/v1/dashboard") return route.fulfill({ json: { data: {
      date: "2026-01-01", timezone: "UTC", pending_reviews: 0, updated_cves: 0, kev_listed: 2, sources: [], watch_configured: true, watched_matches: 1,
      recent: [{ cve_id: cve, title: "合成组件公告", priority: "P1", severity: "critical", kev_status: "listed" }],
      new_poc_evidence: [{ external_key: "CNVD-FIXTURE", source_key: "cnvd", snapshot_id: "poc-evidence" }],
      metrics: { new_cves: 0, high_risk_cves: null, new_poc_disclosures: 1, open_research_tasks: 1 },
      remediation_queue: [
        { cve_id: cve, title: "合成组件公告", priority: "P1", kev_status: "listed", cvss_score: 9.6, watched_match: true,
          score_conflicted: false, open_task_id: "existing-task" },
        { cve_id: secondCve, title: "合成第二条公告", priority: "P2", kev_status: "listed", cvss_score: null,
          watched_match: false, score_conflicted: false, open_task_id: null },
      ],
    } } });
    if (path === "/api/v1/research-tasks") return route.fulfill({ json: { data: [], next_cursor: null } });
    return route.fulfill({ status: 404 });
  });
  await page.goto("/#/dashboard");
  await expect(page.getByRole("link", { name: /^新增漏洞/ })).toContainText("0");
  await expect(page.getByRole("link", { name: /^高危漏洞/ })).toContainText("—");
  await page.getByRole("button", { name: /^新增 PoC 披露/ }).click();
  await expect(page.getByRole("link", { name: "CNVD-FIXTURE" })).toHaveAttribute("href", "#/source-snapshots/poc-evidence");
  await page.setViewportSize({ width: 390, height: 844 });
  const cveCell = page.getByRole("cell").filter({ hasText: cve });
  expect(await cveCell.evaluate(cell => cell.getBoundingClientRect().width)).toBeGreaterThanOrEqual(180);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const first = page.getByRole("listitem").filter({ hasText: cve });
  await expect(first).toContainText("命中关注组件 · CISA KEV 已收录 · CVSS 9.6");
  await expect(first.getByRole("link", { name: "查看已有任务" })).toHaveAttribute("href", "#/research-tasks/existing-task");
  await page.getByRole("link", { name: "登记核查任务" }).click();
  await expect(page.getByLabel("CVE 编号")).toHaveValue(secondCve);
  await expect(page.getByLabel("任务标题")).toHaveValue(`${secondCve} 补丁核查`);
});
