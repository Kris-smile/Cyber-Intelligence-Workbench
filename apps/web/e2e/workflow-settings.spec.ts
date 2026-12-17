import { expect, test } from "@playwright/test";

const initial = {
  intel_auto_sync: false, timezone: "Asia/Shanghai", daily_time: "08:00", schedule_enabled: false, next_daily_due_at: null,
  auto_triage_enabled: false, auto_triage_ready: true, notifications_enabled: false, notification_configured: true, settings_version: 2,
};
const session = { user: { id: "settings-test", login: "fixture", role: "admin" }, csrf_token: "test-csrf" };

test("administrator saves the versioned schedule and retries a checked delivery", async ({ page }) => {
  let settings = { ...initial };
  let delivery = { id: "delivery-test", report_id: "report-test", report_date: "2026-01-01", state: "unknown",
    updated_at: "2026-01-02T02:00:00Z", delivery_generation: 1, last_error_code: "confirmation_timeout", provider_ref: null };
  await page.route("**/api/v1/**", async route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (path === "/api/v1/session") return route.fulfill({ json: { data: session } });
    if (path === "/api/v1/model-profiles") return route.fulfill({ json: { data: [] } });
    if (path === "/api/v1/settings") {
      if (req.method() === "PATCH") {
        expect(req.headers()["if-match"]).toBe('"2"');
        expect(req.headers()["x-csrf-token"]).toBe(session.csrf_token);
        expect(req.postDataJSON()).toEqual({ intel_auto_sync: true, auto_triage_enabled: true, schedule_enabled: true, daily_time: "07:45" });
        settings = { ...settings, ...req.postDataJSON(), settings_version: 3 };
      }
      return route.fulfill({ json: { data: settings } });
    }
    if (path === "/api/v1/notifications") return route.fulfill({ json: { data: [delivery], next_cursor: null } });
    if (path === "/api/v1/notifications/delivery-test/retry") {
      expect(req.method()).toBe("POST");
      expect(req.headers()["x-csrf-token"]).toBe(session.csrf_token);
      expect(req.headers()["idempotency-key"]).toBeTruthy();
      expect(req.postDataJSON()).toEqual({ generation: 1, unsent_evidence: "合成回执核对记录" });
      delivery = { ...delivery, state: "pending", delivery_generation: 2, last_error_code: "" };
      return route.fulfill({ status: 202, json: { data: { job_id: "job-test" } } });
    }
    return route.fulfill({ status: 404 });
  });
  await page.goto("/#/settings");
  await page.getByLabel("自动研判最近 24 小时内修订的 P1 / P2 漏洞").check();
  await page.getByLabel("按来源周期自动采集").check();
  await page.getByLabel("每天生成前一日的草稿").check();
  await page.getByLabel("每日生成时间").fill("07:45");
  await page.getByRole("button", { name: "保存设置" }).click();
  await expect(page.getByText("设置已保存。", { exact: true })).toBeVisible();
  await page.getByText("重新投递", { exact: true }).click();
  await expect(page.getByRole("button", { name: "提交重试" })).toBeDisabled();
  await page.getByLabel("已核实未发送的依据").fill("合成回执核对记录");
  await page.getByRole("button", { name: "提交重试" }).click();
  await expect(page.getByRole("cell", { name: "等待投递", exact: true })).toBeVisible();
  await expect(page.getByText("重新投递", { exact: true })).toHaveCount(0);
});

test("analyst can read the schedule without requesting notification history", async ({ page }) => {
  let historyReads = 0;
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/session") return route.fulfill({ json: { data: { ...session, user: { ...session.user, role: "analyst" } } } });
    if (path === "/api/v1/model-profiles") return route.fulfill({ json: { data: [] } });
    if (path === "/api/v1/settings") return route.fulfill({ json: { data: initial } });
    if (path === "/api/v1/notifications") historyReads++;
    return route.fulfill({ status: 404 });
  });
  await page.goto("/#/settings");
  await expect(page.getByText("定时生成已关闭")).toBeVisible();
  await expect(page.getByRole("button", { name: "保存设置" })).toHaveCount(0);
  expect(historyReads).toBe(0);
});
