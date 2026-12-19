import { expect, test } from "@playwright/test";

const session = { user: { id: "fixture-user", login: "fixture", role: "analyst" }, csrf_token: "fixture-csrf" };

// Route-only synthetic records. Never imported into the workbench.
test("edition switch keeps native IDs, unknown disclosures and reporting advisory links distinct", async ({ page }) => {
  const bulletin = { native_id: "CNVD-FIXTURE", source_key: "cnvd", title: "合成公告", cve_id: null, published_at: null,
    fetched_at: "2026-01-01T01:00:00Z", snapshot_id: "fixture-snapshot", disclosure_evidence: [],
    canonical_url: "https://www.cnvd.org.cn/flaw/show/CNVD-FIXTURE" };
  const url = "https://www.cve.org/CVERecord?id=TEST-FIXTURE";
  const notes: Record<string, unknown>[] = [];
  const observationsPath = "/api/v1/china/advisories/CNVD-FIXTURE/observations";
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === observationsPath && route.request().method() === "POST") {
      const fields = route.request().postDataJSON();
      expect(fields.snapshot_id).toBe(bulletin.snapshot_id);
      expect(await route.request().headerValue("X-CSRF-Token")).toBe(session.csrf_token);
      expect(await route.request().headerValue("Idempotency-Key")).toBeTruthy();
      notes.push({ ...fields, id: "observation", recorded_by: "fixture-user" });
      return route.fulfill({ status: 201, json: { data: notes[0] } });
    }
    const responses: Record<string, unknown> = {
      "/api/v1/session": session,
      "/api/v1/vulnerabilities": [{ cve_id: "TEST-FIXTURE", kev_status: "listed", disclosure_evidence: [
        { kind: "poc", status: "reported", source_key: "cve_program", source_url: url, reference_platforms: ["github", "exploit_db"] },
      ], disclosure_check: { total: 2, reviewed: 1, references_checked: 1 } }],
      "/api/v1/china/advisories": [bulletin],
      "/api/v1/china/advisories/CNVD-FIXTURE": { ...bulletin, history: [bulletin] },
      [observationsPath]: notes,
    };
    await route.fulfill(Object.hasOwn(responses, path) ? { json: { data: responses[path] } } : { status: 404 });
  });
  await page.goto("/#/vulnerabilities");
  await expect(page.getByRole("columnheader", { name: "PoC/EXP" })).toBeVisible();
  await expect(page.getByText("PoC · 已报告")).toBeVisible();
  await expect(page.getByRole("link", { name: "CVE Program" })).toHaveAttribute("href", url);
  await expect(page.getByText("EXP · 已查记录未提及", { exact: true })).toBeVisible();
  await expect(page.getByText("公告引用平台 · GitHub、Exploit-DB")).toBeVisible();
  await expect(page.getByText(/已核查 1\/2 份快照 · 1 份待核查/)).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  const table = page.locator(".ciw-cve-table");
  expect(await table.evaluate(node => node.getBoundingClientRect().right <= window.innerWidth)).toBe(true);
  await table.scrollIntoViewIfNeeded();
  await expect(table.getByRole("link", { name: "CVE Program" })).toBeInViewport();
  expect(await table.evaluate(node => node.parentElement!.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole("link", { name: "中国版" }).click();
  await expect(page.getByRole("link", { name: "中国版" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("cell", { name: "来源未列 CVE" })).toBeVisible();
  await expect(page.getByText("PoC · 未知", { exact: true })).toBeVisible();
  await expect(page.getByText("EXP · 未知", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "CNVD-FIXTURE" }).click();
  await expect(page.getByRole("heading", { name: "来源历史" })).toBeVisible();
  await page.getByText("登记公告核查").click();
  await page.getByLabel("观察时间").fill("2026-01-02T09:00");
  await page.getByLabel("环境摘要").fill("合成本地资产清单");
  await page.getByLabel("证据摘要").fill("合成组件版本记录");
  await page.getByRole("button", { name: "保存核查记录" }).click();
  await expect(page.getByRole("link", { name: "查看当时的公告快照" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "合成公告" })).toBeVisible();
  await expect(page.getByText("合成组件版本记录")).toBeVisible();
  await page.getByRole("link", { name: "国际版" }).click();
  await expect(page.getByText("PoC · 已报告")).toBeVisible();
});

test("Chinese advisory history distinguishes missing review, empty review and an explicit statement", async ({ page }) => {
  const published = "2026-01-01T01:00:00Z";
  const checked = "2026-01-02T01:00:00Z";
  const url = "https://www.cnvd.org.cn/flaw/show/CNVD-FIXTURE";
  const observation = { kind: "poc", status: "withdrawn", evidence_location: "bulletin_body" };
  const review = { parser_version: "fixture-v1", checked_at: checked, observations: [observation] };
  const evidence = { ...observation, source_key: "cnvd", source_url: url, snapshot_id: "current",
    fetched_at: published, checked_at: checked, parser_version: review.parser_version };
  const bulletin = { native_id: "CNVD-FIXTURE", source_key: "cnvd", title: "合成公告", cve_id: null,
    fetched_at: published, snapshot_id: "current", disclosure_evidence: [evidence], canonical_url: url };
  const snapshot = { source_key: "cnvd", fetched_at: published, canonical_url: url };
  const path = "/api/v1/source-snapshots";
  await page.route("**/api/v1/**", async (route) => {
    const responses: Record<string, unknown> = {
      "/api/v1/session": session,
      "/api/v1/china/advisories/CNVD-FIXTURE": { ...bulletin, history: [
        bulletin, { ...bulletin, snapshot_id: "empty", title: "合成空快照", disclosure_evidence: [] },
        { ...bulletin, snapshot_id: "pending", title: "合成待核查快照", disclosure_evidence: [] },
      ] },
      [`${path}/current`]: { ...snapshot, disclosure_review: review },
      [`${path}/empty`]: { ...snapshot, disclosure_review: { ...review, observations: [] } },
      [`${path}/pending`]: { ...snapshot, disclosure_review: null },
    };
    const data = responses[new URL(route.request().url()).pathname];
    await route.fulfill(data === undefined ? { status: 404 } : { json: { data } });
  });
  await page.goto("/#/vulnerabilities/china/CNVD-FIXTURE");
  const evidenceRow = page.getByRole("row").filter({ hasText: "公告正文" });
  await expect(evidenceRow).toContainText("PoC · 已撤回");
  await expect(evidenceRow.getByRole("link", { name: "CNVD" })).toHaveAttribute("href", url);
  await evidenceRow.getByRole("link", { name: "查看快照" }).click();
  await expect(page.getByRole("row", { name: /PoC · 已撤回.*公告正文/ })).toBeVisible();
  await expect(page.getByText("fixture-v1")).toBeVisible();

  await page.goBack();
  await page.getByRole("row", { name: /合成空快照/ }).getByRole("link", { name: "查看快照" }).click();
  await expect(page.getByText("已核查，此快照无披露声明。")).toBeVisible();
  await page.goBack();
  await page.getByRole("row", { name: /合成待核查快照/ }).getByRole("link", { name: "查看快照" }).click();
  await expect(page.getByText("此快照尚未进行本地核查。")).toBeVisible();
});

test("disabled models and daily CVE trend are usable with no provider credentials", async ({ page }) => {
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const responses: Record<string, unknown> = {
      "/api/v1/session": session, "/api/v1/model-profiles": [], "/api/v1/ai-runs": [],
      "/api/v1/component-hotspots": {
        days: Number(url.searchParams.get("days")), from: "2026-01-01T12:00:00Z", to: "2026-01-08T12:00:00Z",
        items: [{ component_id: "test-component", ecosystem: "maven", namespace: "fixture", name: "package",
          watched: true, cve_count: 2, high_count: 1 }],
      },
      "/api/v1/trends": { points: [{ date: "2026-01-01", count: 3 }], bucket: "day", metric: "new_cves", timezone: "UTC" },
    };
    if (url.pathname === "/api/v1/trends") expect(url.searchParams.get("bucket")).toBe("day");
    await route.fulfill(Object.hasOwn(responses, url.pathname) ? { json: { data: responses[url.pathname] } } : { status: 404 });
  });
  await page.goto("/#/ai-runs");
  await expect(page.getByText("模型未启用。管理员配置模型后可提交分析。")).toBeVisible();
  await page.getByRole("link", { name: "热点趋势中心" }).click();
  await expect(page.getByRole("img", { name: /新增 CVE趋势图/ })).toBeVisible();
  const monthly = page.waitForRequest(request => {
    const url = new URL(request.url());
    if (url.pathname !== "/api/v1/trends") return false;
    const start = Date.parse(url.searchParams.get("from") ?? "");
    const end = Date.parse(url.searchParams.get("to") ?? "");
    return end - start === 30 * 86400 * 1000;
  });
  await page.getByRole("button", { name: "最近 30 天" }).click();
  await monthly;
  await page.getByText("查看数据表").click();
  await expect(page.getByRole("cell", { name: "3", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "查看组件热点排行" }).click();
  const hotspot = page.getByRole("row").filter({ hasText: "fixture:package" });
  await expect(hotspot.getByRole("link")).toHaveAttribute("href", "#/components/test-component");
  await expect(hotspot.getByRole("cell", { name: "2", exact: true })).toBeVisible();
  const rankingRequest = page.waitForRequest(req => req.url().endsWith("/component-hotspots?days=30"));
  await page.getByRole("button", { name: "最近 30 天" }).click();
  await rankingRequest;
});

test("research form creates a task, appends a result and closes with the task version", async ({ page }) => {
  const task = { id: "fixture-task", title: "合成补丁核查", objective: "核对本地版本", cve_id: "CVE-2000-0000", status: "open", lock_version: 1 };
  let result: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    let data: unknown;
    if (path === "/api/v1/session") data = session;
    if (req.method() !== "GET") expect(req.headers()["x-csrf-token"]).toBe(session.csrf_token);
    if (path === "/api/v1/research-tasks") {
      if (req.method() === "POST") {
        expect(req.postDataJSON().title).toBe(task.title);
        expect(req.headers()["idempotency-key"]).toBeTruthy();
        data = task;
      } else data = [];
    } else if (path.endsWith("/fixture-task")) {
      if (req.method() === "PATCH") {
        expect(req.headers()["if-match"]).toBe('"1"');
        task.status = req.postDataJSON().status;
        task.lock_version++;
      }
      data = task;
    } else if (path.endsWith("/results")) {
      if (req.method() === "POST") {
        expect(req.headers()["idempotency-key"]).toBeTruthy();
        result = { ...req.postDataJSON(), id: "test-result", recorded_by: "fixture-user" };
        data = result;
      } else data = result ? [result] : [];
    }
    await route.fulfill(data === undefined ? { status: 404 } : { json: { data } });
  });
  await page.goto("/#/research-tasks");
  await page.getByText("新建研究任务").click();
  await page.getByLabel("CVE 编号").fill(task.cve_id);
  await page.getByLabel("任务标题").fill(task.title);
  await page.getByLabel("验证目标").fill(task.objective);
  await page.getByRole("button", { name: "创建任务" }).click();
  const imported = { schema_version: "ciw-inventory-1", method_kind: "inventory", outcome: "confirmed",
    observed_at: "2026-01-01T01:00:00Z", environment_summary: "合成盘点环境", evidence_summary: "合成清单核查结果" };
  await page.getByLabel("导入离线清单核查结果").setInputFiles({
    name: "fixture.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(imported)),
  });
  await expect(page.getByLabel("证据摘要")).toHaveValue(imported.evidence_summary);
  await expect(page.getByLabel("验证方法")).toHaveValue("inventory");
  expect(result).toBeUndefined();
  await page.getByLabel("观察时间").fill("2026-01-01T10:00");
  await page.getByLabel("环境摘要").fill("合成环境");
  await page.getByLabel("证据摘要").fill("合成版本清单");
  await page.getByRole("button", { name: "保存记录" }).click();
  await expect(page.getByText("合成版本清单", { exact: true })).toBeVisible();
  await page.getByLabel("任务状态").selectOption("closed");
  await page.getByRole("button", { name: "保存状态" }).click();
  await expect(page.getByRole("heading", { name: "追加验证记录" })).toHaveCount(0);
});

test("analyst selects a revision and reviews a cited, structured model inference", async ({ page }) => {
  let reviewed = false;
  const revision = "fixture-revision";
  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    let data: unknown;
    switch (path) {
      case "/api/v1/session": data = session; break;
      case "/api/v1/model-profiles": data = [{ key: "workspace", model_id: "synthetic-model", config_version: "v1" }]; break;
      case "/api/v1/vulnerabilities/FIXTURE/revisions": data = [{ id: revision, revision_no: 2, effective_at: "2026-01-01T00:00:00Z" }]; break;
      case "/api/v1/ai-runs":
        if (req.method() === "GET") { data = []; break; }
        expect(req.postDataJSON()).toEqual({ agent_key: "vulnerability_triage", vulnerability_revision_id: revision, model_profile_key: "workspace" });
        expect(req.headers()["x-csrf-token"]).toBe(session.csrf_token);
        expect(req.headers()["idempotency-key"]).toBeTruthy();
        data = { id: "fixture-run", job_id: "fixture-job" };
        break;
      case "/api/v1/ai-runs/fixture-run":
        data = { id: "fixture-run", agent_key: "vulnerability_triage", state: "succeeded", model_id: "synthetic-model", config_version: "v1",
          review_status: reviewed ? "accepted" : "pending", prompt_version: "fixture", schema_version: "1", vulnerability_revision_id: revision,
          inputs: [{ id: "fixture-evidence", field: "cvss", value: "合成证据摘要", snapshot_id: "fixture-snapshot", source_key: "fixture" }],
          output: { summary: "需要人工补充证据。", findings: [{ statement: "风险条件仍需人工核实。", kind: "inference", confidence: "low", evidence_ids: ["fixture-evidence"] }],
            defensive_actions: [], unknowns: [] }, reviews: reviewed ? [{ id: "fixture-review", decision: "accepted", note: "用于合成测试", reviewer_id: "fixture-user" }] : [] };
        break;
      case "/api/v1/ai-runs/fixture-run/reviews":
        expect(req.postDataJSON()).toEqual({ decision: "accepted", note: "用于合成测试" });
        expect(req.headers()["idempotency-key"]).toBeTruthy();
        reviewed = true;
        data = { id: "fixture-review" };
        break;
    }
    await route.fulfill(data === undefined ? { status: 404 } : { json: { data } });
  });
  await page.goto("/#/ai-runs");
  await page.getByLabel("CVE 编号").fill("fixture");
  await page.getByRole("button", { name: "选择修订" }).click();
  await page.getByRole("button", { name: "提交模型分析" }).click();
  await expect(page.getByText("AI 推断", { exact: true })).toBeVisible();
  await page.getByText("查看依据（1）").click();
  await expect(page.getByText("合成证据摘要")).toBeVisible();
  await page.getByLabel("结论").selectOption("accepted");
  await page.getByLabel("审核说明").fill("用于合成测试");
  await page.getByRole("button", { name: "保存审核" }).click();
  await expect(page.getByRole("heading", { name: "审核历史" })).toBeVisible();
});

for (const catalog of [
  { route: 'vulnerabilities', path: '/api/v1/vulnerabilities', searchLabel: '检索 CVE' },
  { route: 'vulnerabilities/china', path: '/api/v1/china/advisories', searchLabel: '检索中国公告' },
]) {
  test(`${catalog.route} shows filtered totals, page sizes and direct navigation`, async ({ page }) => {
    await page.route('**/api/v1/**', async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname === '/api/v1/session') return route.fulfill({ json: { data: session } });
      if (url.pathname !== catalog.path) return route.fulfill({ status: 404 });
      const size = Number(url.searchParams.get('limit'));
      const current = Number(url.searchParams.get('page'));
      expect([10, 25, 50, 100]).toContain(size);
      const total = url.searchParams.has('q') ? 0 : 221;
      const count = Math.max(0, Math.min(size, total - size * (current - 1)));
      const data = Array.from({ length: count }, (_, i) => {
        const id = `FIXTURE-${(current - 1) * size + i + 1}`;
        return { cve_id: id, native_id: id, source_key: 'cnvd', title: '分页夹具', disclosure_evidence: [] };
      });
      return route.fulfill({ json: { data, pagination: {
        page: current, page_size: size, total, total_pages: Math.ceil(total / size),
      } } });
    });
    await page.goto(`/#/${catalog.route}`);
    const pager = page.getByRole('navigation', { name: '漏洞目录分页' });
    await expect(pager).toContainText('共 221 条 · 第 1 / 9 页');
    await expect(pager.getByRole('button', { name: '上一页' })).toBeDisabled();
    await pager.getByLabel('目标页码').fill('7');
    await pager.getByRole('button', { name: '跳转' }).click();
    await expect(page.getByRole('link', { name: 'FIXTURE-151', exact: true })).toBeVisible();
    await pager.getByLabel('每页条数').selectOption('10');
    await expect(pager).toContainText('第 1 / 23 页');
    await pager.getByRole('button', { name: '第 23 页', exact: true }).click();
    await expect(page.getByRole('link', { name: 'FIXTURE-221', exact: true })).toBeVisible();
    await expect(pager.getByRole('button', { name: '下一页' })).toBeDisabled();
    await page.getByRole('searchbox', { name: catalog.searchLabel }).fill('missing-fixture');
    await page.getByRole('button', { name: '查询' }).click();
    await expect(pager).toContainText('共 0 条 · 0 页');
    await expect(pager.getByRole('button', { name: '上一页' })).toBeDisabled();
    await expect(pager.getByLabel('每页条数')).toHaveValue('10');
  });
}

test("mention search and page size changes made together reach the API", async ({ page }) => {
  let filters: Record<string, string> = {};
  await page.route("**/api/v1/**", route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/session")) return route.fulfill({ json: { data: session } });
    if (!url.pathname.endsWith("/public-artifacts/mentions")) return route.fulfill({ status: 404 });
    filters = Object.fromEntries(url.searchParams);
    return route.fulfill({ json: { data: [], pagination: {
      page: 1, page_size: Number(filters.limit), total: 0, total_pages: 0,
    } } });
  });
  await page.goto("/#/public-artifacts?view=mentions&kind=exp");
  const main = page.getByRole("main");
  await expect(main.getByRole("navigation", { name: "公告提及分页" })).toBeVisible();
  await main.getByRole("searchbox").fill("CVE-2099-12345");
  await main.evaluate(el => {
    el.querySelector("form")!.requestSubmit();
    const size = el.querySelector<HTMLSelectElement>('select[aria-label="每页条数"]')!;
    size.value = "10";
    size.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await expect.poll(() => filters).toMatchObject({ q: "CVE-2099-12345", kind: "exp", page: "1", limit: "10" });
});

test("grouped public PoC catalog retains search, page and open sources on both return paths", async ({ page }) => {
  const nativeId = "CNVD-2099-00001", cve = "CVE-2099-10001";
  const group = { identifier: cve, title: "合成目录", cve_id: cve, catalog_cve: cve, native_id: nativeId,
    public_source_count: 1, checked_at: "2099-01-01T00:00:00Z" };
  const api = "/api/v1/public-artifacts/catalog/vulnerabilities";
  const source = { external_key: nativeId, native_id: nativeId, source_title: "合成来源", source_key: "cnvd",
    source_url: "https://www.cnvd.org.cn/flaw/show/" + nativeId, snapshot_id: "native-snapshot",
    observations: [{ kind: "poc", status: "public" }], checked_at: group.checked_at, fetched_at: group.checked_at };
  await page.route("**/api/v1/**", route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/session")) return route.fulfill({json: {data: session}});
    if (url.pathname === api) {
      const current = Number(url.searchParams.get("page")), limit = Number(url.searchParams.get("limit"));
      const filtered = url.searchParams.get("q") === "合成";
      const first = Array.from({ length: 10 }, (_, i) => ({ ...group, identifier: "CNVD-2099-" + (11000 + i),
        native_id: "CNVD-2099-" + (11000 + i), catalog_cve: null, cve_id: null }));
      const total = filtered ? 11 : 25;
      return route.fulfill({json: {data: current === 2 ? [group] : first,
        pagination: {page: current, page_size: limit, total, total_pages: Math.ceil(total / limit)}}});
    }
    if (url.pathname === api + "/" + cve + "/sources") return route.fulfill({json: {data: [source,
      { ...source, native_id: null, source_key: "nvd", external_key: cve, snapshot_id: "second",
        source_url: "https://nvd.nist.gov/vuln/detail/" + cve, observations: [{kind: "poc", status: "withdrawn"}] }]}});
    if (url.pathname.endsWith("/source-snapshots/native-snapshot")) return route.fulfill({json: {data: {
      external_key: nativeId, source_key: "cnvd", id: source.snapshot_id, fetched_at: group.checked_at }}});
    return route.fulfill({status: 404});
  });
  await page.goto("/#/public-artifacts");
  const search = page.getByRole("searchbox", { name: "检索公开 PoC" });
  const pager = page.getByRole("navigation", { name: "公开 PoC 分页" });
  await search.fill("合成");
  await search.press("Enter");
  await pager.getByLabel("每页条数").selectOption("10");
  await pager.getByRole("button", { name: "下一页" }).click();
  await page.getByRole("button", { name: `展开 ${cve} 的来源公告` }).press("Enter");
  const sources = page.getByRole("list", { name: `${cve} 的来源公告` });
  await expect(sources).toContainText("PoC · 已撤回");
  await expect(sources).toContainText("PoC · 已公开");
  await expect(sources).toContainText("EXP · 未见明确声明");
  const snapshot = sources.locator("a[href*='source-snapshots/native-snapshot']");
  const listURL = page.url();
  for (const browserBack of [true, false]) {
    await snapshot.press("Enter");
    await expect(page.getByRole("heading", { name: "来源快照", exact: true })).toBeVisible();
    if (browserBack) await page.goBack();
    else await page.locator("main").getByRole("link", { name: "PoC / EXP 中心" }).click();
    await expect(page).toHaveURL(listURL);
    await expect(search).toHaveValue("合成");
    await expect(pager).toContainText("共 11 个漏洞 · 第 2 / 2 页");
    await expect(snapshot).toBeVisible();
  }
});

test("mapped bulletin explains a report from another source and preserves the pending review path", async ({ page }) => {
  const native = "CNVD-2099-00001", cve = "CVE-2099-10001";
  const path = "/api/v1/china/advisories/" + native;
  const own = { kind: "poc", status: "withdrawn", source_key: "cnvd", snapshot_id: "own",
    source_url: `https://www.cnvd.org.cn/flaw/show/${native}` };
  const other = { kind: "poc", status: "public", source_key: "nvd", snapshot_id: "linked",
    source_url: `https://nvd.nist.gov/vuln/detail/${cve}` };
  let accepted = true;
  await page.route("**/api/v1/**", route => {
    const endpoint = new URL(route.request().url()).pathname;
    const responses: Record<string, unknown> = {
      "/api/v1/session": session,
      [path]: { native_id: native, cve_id: cve, history: [], source_key: "cnvd", title: "合成公告",
        snapshot_id: "own", canonical_url: own.source_url, disclosure_evidence: [own],
        report_evidence: accepted ? [own, other] : [own], report_check: { total: 2, reviewed: 2, references_checked: 1 },
        research_report_available: accepted, pending_report_review: accepted ? null : { run_id: "fixture", snapshot_id: "linked" } },
      [path + "/observations"]: [],
    };
    return route.fulfill({ json: { data: responses[endpoint] } });
  });
  await page.goto("/#/vulnerabilities/china/" + native);
  const panel = page.locator("section").filter({ has: page.getByRole("heading", { name: "研究报告与披露依据" }) });
  await expect(panel.getByRole("button", { name: /预览研究报告/ })).toBeVisible();
  await expect(panel).toContainText("仍有当前依据确认 PoC 已公开");
  const external = panel.getByRole("row").filter({ hasText: "关联 CVE 的其他公告" });
  await expect(external).toContainText("PoC · 已公开");
  await expect(external.getByRole("link", { name: "查看快照" })).toHaveAttribute("href", "#/source-snapshots/linked");
  accepted = false;
  await page.reload();
  await expect(panel).toContainText("暂无研究报告");
  await expect(panel.getByRole("link", { name: /下载研究报告/ })).toHaveCount(0);
  await expect(panel.getByRole("link", { name: "查看待审建议" })).toHaveAttribute("href", "#/ai-runs/fixture");
  await expect(panel.getByRole("link", { name: "建议引用的快照" })).toHaveAttribute("href", "#/source-snapshots/linked");
});
