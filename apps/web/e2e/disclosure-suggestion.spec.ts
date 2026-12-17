import { expect, test } from "@playwright/test";

const session = { user: { id: "reviewer", login: "fixture", role: "analyst" }, csrf_token: "fixture-csrf" };
const snapshot = "fixture-snapshot";
const run = "fixture-run";
const when = "2026-01-01T00:00:00Z";
const excerpt = { field: "disclosure_excerpt", id: "fixture-excerpt", snapshot_id: snapshot, source_key: "cnvd",
  locator: "bulletin_body", value: "厂商公告表示概念验证已公开。" };
const opinion = { attribution: "analyst_review", run_id: run, reviewed_by: "fixture", checked_at: when,
  evidence_location: excerpt.locator, review_id: "review-fixture", source_key: "cnvd", source_url: "https://www.cnvd.org.cn/",
  kind: "poc", status: "public", snapshot_id: snapshot, fetched_at: when };

test("an analyst submits a stored excerpt with consent, reviews it, and sees the attributed observation", async ({ page }) => {
  let accepted = false;
  let submitted = false;
  let enabled = true;
  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    let data: unknown;
    switch (url.pathname.slice("/api/v1".length)) {
      case "/session": data = session; break;
      case "/model-profiles": data = enabled ? [{ key: "workspace", model_id: "test", config_version: "fixture" }] : []; break;
      case `/source-snapshots/${snapshot}`:
        data = { id: snapshot, source_key: "cnvd", fetched_at: when, disclosure_excerpts: [
          { ...excerpt, id: "other-excerpt", locator: "bulletin_summary", value: "披露状态未知。" }, excerpt,
        ], analyst_observations: accepted ? [opinion] : [] };
        break;
      case "/ai-runs": {
        if (req.method() === "POST") {
          expect(req.postDataJSON()).toEqual({ agent_key: "disclosure_suggestion", model_profile_key: "workspace",
            snapshot_id: snapshot, excerpt_id: excerpt.id, excerpt_consent: true });
          expect(req.headers()["x-csrf-token"]).toBe(session.csrf_token);
          expect(req.headers()["idempotency-key"]).toBeTruthy();
          submitted = true;
          data = { id: run, job_id: "job" };
          break;
        }
        expect(url.searchParams.get("agent_key")).toBe("disclosure_suggestion");
        expect(url.searchParams.get("review_status")).toBe("pending");
        data = !accepted && submitted ? [{ id: run, agent_key: "disclosure_suggestion", snapshot_id: snapshot,
          created_at: when, review_status: "pending", state: "succeeded" }] : [];
        break;
      }
      case `/ai-runs/${run}`:
        data = { id: run, agent_key: "disclosure_suggestion", snapshot_id: snapshot, state: "succeeded",
          created_at: when, review_status: accepted ? "accepted" : "pending", model_id: "test", config_version: "fixture",
          prompt_version: "fixture", schema_version: "1", inputs: [excerpt],
          output: { snapshot_id: snapshot, excerpt_id: excerpt.id, quote: "概念验证已公开", kind: "poc", status: "public" },
          reviews: accepted ? [{ id: opinion.review_id, decision: "accepted", reviewer_id: "reviewer", created_at: when }] : [] };
        break;
      case `/ai-runs/${run}/reviews`:
        expect(req.postDataJSON()).toEqual({ decision: "accepted", note: "已核对公告" });
        expect(req.headers()["idempotency-key"]).toBeTruthy();
        accepted = true;
        data = { id: opinion.review_id };
        break;
      case "/china/advisories/FIXTURE":
        data = { native_id: "FIXTURE", title: "合成公告", source_key: "cnvd", canonical_url: opinion.source_url,
          disclosure_evidence: accepted ? [opinion] : [], history: [] };
        break;
    }
    await route.fulfill(data === undefined ? { status: 404 } : { json: { data } });
  });

  await page.goto(`/#/source-snapshots/${snapshot}`);
  const submit = page.getByRole("button", { name: "提交披露建议分析" });
  await expect(submit).toBeDisabled();
  await page.getByRole("checkbox").check();
  await page.getByRole("combobox", { name: "公告摘录", exact: true }).selectOption("1");
  await expect(submit).toBeDisabled();
  await page.getByRole("checkbox").check();
  await submit.click();
  await expect(page.getByRole("heading", { name: "AI 披露建议" })).toBeVisible();
  await expect(page.getByText("概念验证已公开", { exact: true })).toBeVisible();

  enabled = false;
  await page.getByRole("link", { name: "返回披露建议待审队列" }).click();
  await page.getByRole("link", { name: "公告披露建议" }).click();
  await page.getByLabel("结论").selectOption("accepted");
  await page.getByLabel("审核说明").fill("已核对公告");
  await page.getByRole("button", { name: "保存审核" }).click();
  await expect(page.getByRole("heading", { name: "审核历史" })).toBeVisible();
  await page.getByRole("link", { name: "返回披露建议待审队列" }).click();
  await expect(page.getByText("暂无待审核的披露建议。")).toBeVisible();
  await page.goto(`/#/source-snapshots/${snapshot}`);
  await expect(page.getByText("模型未启用。可在本地查看摘录和已有审核记录。")).toBeVisible();
  await expect(page.getByRole("heading", { name: "人工确认的披露判断" })).toBeVisible();
  await page.goto("/#/vulnerabilities/china/FIXTURE");
  await expect(page.getByText("人工确认", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "人工审核记录" })).toHaveAttribute("href", `#/ai-runs/${run}`);
});

test("a model abstention stays unconfirmed", async ({ page }) => {
  await page.route("**/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/session")) return route.fulfill({ json: { data: session } });
    if (path.endsWith(`/ai-runs/${run}`)) return route.fulfill({ json: { data: {
      id: run, agent_key: "disclosure_suggestion", snapshot_id: snapshot, state: "succeeded",
      inputs: [excerpt], output: { snapshot_id: snapshot, excerpt_id: excerpt.id, quote: "", kind: "unknown", status: "unknown" },
      reviews: [], review_status: "pending", created_at: when,
    } } });
    return route.fulfill({ status: 404 });
  });
  await page.goto(`/#/ai-runs/${run}`);
  await expect(page.getByText("模型没有给出明确的披露建议。")).toBeVisible();
  await expect(page.getByRole("option", { name: "采纳", exact: true })).toHaveJSProperty("disabled", true);
});
