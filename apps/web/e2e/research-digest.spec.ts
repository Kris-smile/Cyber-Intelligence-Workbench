import { expect, test } from "@playwright/test";

const session = { user: { id: "fixture", login: "user", role: "analyst" }, csrf_token: "test" };
const cve = "CVE-2099-10001";
const when = "2099-09-17T08:00:00Z";
const published = "2099-01-01T00:00:00Z";
const disclosure = {
  kind: "poc", status: "public", source_key: "cnvd", source_url: "https://www.cnvd.org.cn/",
  snapshot_id: "fixture-source", fetched_at: when, upstream_updated_at: published,
};
const entry = {
  identifier: cve, cve_id: cve, title: "合成组件公告", severity: "high", cvss_score: 7.4, score_conflicted: true,
  kev_status: "unknown", observed_at: when, upstream_updated_at: when, published_at: published, source_key: "cnvd",
  snapshot_id: "fixture-source", observations: [disclosure, { ...disclosure, kind: "unknown", status: "reported" }],
  source_url: "https://www.cnvd.org.cn/", recent_upstream: false, watched_component: true,
  changes: ["advisory_update", "disclosure_change"], components: [{ ecosystem: "maven", namespace: "org.example", name: "fixture",
    raw_range: "< 2.0", status: "asserted" }], more_components: false, detail_path: `#/vulnerabilities/${cve}`,
};

test("rolling briefing keeps disclosure kinds and timestamps distinct across windows and pagination", async ({ page }) => {
  let downloads = 0;
  page.on("download", () => { downloads++; });
  await page.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const reply = (data: unknown) => route.fulfill({ json: { data } });
    if (path === "/api/v1/session") return reply(session);
    if (path === "/api/v1/research-digest") {
      const hours = Number(url.searchParams.get("hours")), n = Number(url.searchParams.get("page"));
      const publishedOnly = url.searchParams.get("published_only") === "true";
      const current = publishedOnly ? { ...entry, published_at: "2099-09-16" } : entry;
      const items = hours === 72 ? [] : [n === 1 ? current : { ...entry, identifier: "CNVD-2099-12345", cve_id: null,
        title: "原生编号公告", detail_path: "#/vulnerabilities/china/CNVD-2099-12345", observations: [] }];
      return reply({ hours, window_start: "2099-09-15T08:00:00Z", window_end: when, page: n, page_size: 15,
        total: hours === 72 ? 0 : 16, total_pages: hours === 72 ? 0 : 2, items });
    }
    if (path === "/api/v1/settings") return reply({timezone: "Asia/Shanghai"});
    if (path === "/api/v1/reports") return reply([]);
    if (path.endsWith("/research-digest.md")) {
      expect(url.searchParams.get("published_only")).toBe("true");
      expect(url.searchParams.get("hours")).toBe("72");
      return route.fulfill({ contentType: "text/markdown", body: "# 合成本期精选\n\n- 已按窗口筛选",
        headers: { "Content-Disposition": "attachment; filename=fixture.md" } });
    }
    if (path.endsWith("/research-report.md")) {
      expect(url.searchParams.get("preview")).toBe("true");
      return route.fulfill({json: { identifier: cve, generated_at: when, basis: "a".repeat(64),
        filename: cve + "-research.md", snapshots: [{ snapshot_id: "fixture-source", source_key: "cve_program", external_key: cve }],
        body: "# 合成研究报告\n\n## 当前披露依据\n\n&lt;em&gt;按文字显示的来源摘要&lt;/em&gt;\n\n- [cve\\_program](<https://www.cve.org/>) · 快照 `fixture-source`" }});
    }
    if (path.endsWith("/inventory-rule")) return route.fulfill({ json: { revision: Number(url.searchParams.get("revision") ?? 2) } });
    if (path.endsWith("/revisions")) return reply([{ id: "r1", revision_no: 1, ...entry }]);
    if (path.endsWith(cve)) return reply({ ...entry, research_report_available: true, field_provenance: {}, claims: [], ranges: [], artifacts: [] });
    return route.fulfill({ status: 404 });
  });
  await page.goto("/#/reports");
  await page.getByRole("link", { name: "研究选题速览" }).click();
  await expect(page.getByRole("heading", { name: "研究选题速览" })).toBeVisible();
  const article = page.getByRole("article");
  await expect(article).toContainText("PoC 已公开");
  await expect(article).toContainText("EXP 未知");
  await expect(article).toContainText("类型未注明 已报告");
  await expect(article).toContainText("来源分歧");
  await expect(article).toContainText("命中关注组件");
  await expect(article.locator("footer").getByRole("link", { name: "CNVD", exact: true })).toHaveAttribute("href", "https://www.cnvd.org.cn/");
  await expect(article).toContainText("披露声明变化");
  await article.getByText("核对披露证据", { exact: false }).click();
  await expect(article.getByRole("link", { name: "来源快照" }).first()).toHaveAttribute("href", "#/source-snapshots/fixture-source");
  await page.getByRole("button", { name: "下一页" }).click();
  await expect(page.getByRole("link", { name: "CNVD-2099-12345" })).toHaveAttribute("href", "#/vulnerabilities/china/CNVD-2099-12345");
  const firstPublication = page.getByLabel("仅看窗口内首次披露");
  await expect(firstPublication).not.toBeChecked();
  const filtered = page.waitForRequest(req => {
    const url = new URL(req.url());
    return url.pathname.endsWith("/research-digest") && url.searchParams.get("published_only") === "true"
      && url.searchParams.get("recent_only") === "true" && url.searchParams.get("page") === "1";
  });
  await firstPublication.check();
  await filtered;
  await expect(article.locator("footer")).toContainText("首次披露 2099-09-16");
  await expect(article.locator("footer")).toContainText("上游修订");
  await expect(article.locator("footer")).toContainText("本地观察");
  await page.getByRole("button", { name: "最近 72 小时" }).click();
  await expect(page.getByRole("link", { name: /下载本期精选/ })).toHaveAttribute("href", "/api/v1/research-digest.md?hours=72&recent_only=true&published_only=true");
  const preview = page.getByRole("button", { name: /预览本期精选/ });
  await preview.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "合成本期精选" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(preview).toBeFocused();
  await expect(page.getByText("该窗口内暂无已入库的漏洞变化。", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "最近 48 小时" }).click();
  await page.getByRole("link", { name: cve, exact: true }).click();
  await expect(page.getByRole("link", { name: "下载研究报告（Markdown）" })).toHaveAttribute("href", `/api/v1/vulnerabilities/${cve}/research-report.md`);
  await expect(page.getByRole("link", { name: "下载资产清单核查规则（JSON）" })).toHaveAttribute("href", `/api/v1/vulnerabilities/${cve}/inventory-rule`);
  await expect(page.getByRole("link", { name: "下载第 1 版规则" })).toHaveAttribute("href", `/api/v1/vulnerabilities/${cve}/inventory-rule?revision=1`);
  await page.getByRole("button", { name: /预览研究报告/ }).click();
  await expect(dialog.getByRole("heading", { name: "当前披露依据" })).toBeVisible();
  await expect(dialog.getByText("<em>按文字显示的来源摘要</em>")).toBeVisible();
  await expect(dialog.locator("em")).toHaveCount(0);
  await expect(dialog.getByRole("link", { name: "cve_program", exact: true })).toHaveAttribute("href", "https://www.cve.org/");
  await expect(dialog.locator("code")).toHaveText("fixture-source");
  await dialog.getByRole("button", { name: "关闭预览" }).click();
  for (const [name, revision] of [["预览资产清单核查规则（JSON）", 2], ["预览第 1 版规则", 1]] as const) {
    await page.getByRole("button", { name }).click();
    await expect(dialog.locator("pre")).toHaveText(JSON.stringify({ revision }, null, 2));
    await page.keyboard.press("Escape");
  }
  expect(downloads).toBe(0);
});

test("research library links observations and revision exports from a single file", async ({ page }) => {
  await page.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    const data = url.pathname.endsWith("/session")
      ? session
      : url.pathname.endsWith("/research-library")
        ? { items: url.searchParams.get("q") ? [] : [{identifier: cve, kind: "cve", cve_id: cve, title: "合成核查对象", task_count: 2,
            result_count: 1, research_report_available: true, latest_task_id: "latest-task", latest_result: {method_kind: "inventory",
              outcome: "inconclusive", observed_at: when, task_id: "evidence-task"}},
            {identifier: "CNVD-FIXTURE", kind: "china", cve_id: null, title: "合成中国公告", task_count: 0, result_count: 1,
              research_report_available: false, latest_task_id: null, latest_result: {method_kind: "patch", outcome: "confirmed", observed_at: when, task_id: null}}], total: 2, page: 1,
            page_size: 25, total_pages: 1 }
        : [];
    await route.fulfill({json: {data}});
  });
  await page.goto("/#/research-tasks");
  await page.getByRole("link", {name: "研究知识库"}).click();
  await expect(page.getByRole("link", {name: "最近任务"})).toHaveAttribute("href", "#/research-tasks/latest-task");
  await expect(page.getByRole("row").filter({hasText: cve}).getByRole("link", {name: "下载研究报告"})).toHaveAttribute("href", `/api/v1/vulnerabilities/${cve}/research-report.md`);
  const native = page.getByRole("row").filter({hasText: "CNVD-FIXTURE"});
  await expect(native.getByRole("link", {name: "查看来源记录"})).toHaveAttribute("href", "#/vulnerabilities/china/CNVD-FIXTURE");
  await expect(native.getByRole("button", {name: /预览研究报告/})).toHaveCount(0);
  await expect(native.getByRole("link", {name: "最近任务"})).toHaveCount(0);
  await page.getByLabel("搜索研究档案").fill("missing fixture");
  await page.getByRole("button", {name: "查询", exact: true}).click();
  await expect(page.getByText("没有符合条件的研究档案。")).toBeVisible();
});

test("report download rechecks the preview basis and saves only the reviewed bytes", async ({ page }) => {
  const path = "/api/v1/vulnerabilities/" + cve;
  const body = (version: number) => `# 版本 ${version}\n\n合成证据，文件保留尾行。\n`;
  let version = 1;
  let eligible = true;
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.route("**/api/v1/**", route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/session")) return route.fulfill({json: {data: session}});
    if (url.pathname === path) return route.fulfill({json: {data: { ...entry, research_report_available: eligible,
      field_provenance: {}, claims: [], ranges: [], artifacts: [] }}});
    if (url.pathname.endsWith("/revisions")) return route.fulfill({json: {data: []}});
    if (url.pathname === path + "/research-report.md") {
      if (!eligible) return route.fulfill({status: 404});
      const basis = String(version).repeat(64);
      if (url.searchParams.get("preview") === "true") return route.fulfill({json: {identifier: cve, basis,
        filename: cve + "-research.md", generated_at: when, snapshots: [{snapshot_id: "s"+version, source_key: "nvd", external_key: cve}],
        body: body(version)}});
      return route.fulfill({ status: url.searchParams.get("verify_basis") === basis ? 204 : 412 });
    }
    return route.fulfill({status: 404});
  });
  await page.goto("/#/vulnerabilities/" + cve);
  await page.getByRole("button", {name: /预览研究报告/}).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", {name: "版本 1"})).toBeVisible();
  version = 2;
  await dialog.getByRole("button", {name: "下载此版本"}).click();
  await expect(dialog).toContainText("报告依据已更新");
  await expect(dialog.getByRole("button", {name: "下载此版本"})).toHaveCount(0);
  expect(downloads).toBe(0);
  await dialog.getByRole("button", {name: /重新预览/}).click();
  await expect(dialog.getByRole("heading", {name: "版本 2"})).toBeVisible();
  const nextDownload = page.waitForEvent("download");
  await dialog.getByRole("button", {name: "下载此版本"}).click();
  const file = await nextDownload;
  expect(file.suggestedFilename()).toBe(cve + "-research.md");
  const stream = await file.createReadStream();
  const chunks = [];
  for await (const chunk of stream!) chunks.push(chunk);
  expect(Buffer.concat(chunks).equals(Buffer.from(body(2)))).toBe(true);
  eligible = false;
  await dialog.getByRole("button", {name: "下载此版本"}).click();
  await expect(dialog.getByRole("link", {name: /查看.*快照/})).toHaveAttribute("href", "#/source-snapshots/s2");
  await expect(dialog.getByRole("button", {name: "下载此版本"})).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByText("暂无研究报告。")).toBeVisible();
  expect(downloads).toBe(1);
});
