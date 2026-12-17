import { expect, test } from "@playwright/test";

test("analyst generates, edits and publishes a versioned daily report", async ({ page }) => {
  const revisions = [{id:"first", revision_no:1, body_markdown:"# 合成日报", created_at:"2026-12-17T12:00:00Z", items:[]}];
  const report = {id:"fixture-report", report_date:"2026-12-17", timezone:"Asia/Shanghai", lock_version:1,
    current_draft_id:"first", published_revision_id:null as string | null};
  let generated = false;
  await page.route("**/api/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/api/v1".length);
    const reply = (data: unknown, status=200) => route.fulfill({status,json:{data}});
    if (path === "/session") return reply({user:{id:"fixture", login:"test", role:"analyst"},csrf_token:"local"});
    if (path === "/settings") return reply({timezone:report.timezone});
    if (path === "/reports") return reply(generated ? [report] : []);
    if (path === "/reports/generate") {
      expect(request.headers()["idempotency-key"]).toBeTruthy();
      expect(request.postDataJSON().report_date).toBe(report.report_date);
      generated = true;
      return reply({job_id:"generate"},202);
    }
    if (path === "/jobs/generate") return reply({state:"succeeded",result_ref:{report_id:report.id}});
    if (path === `/reports/${report.id}`) return reply({...report,current_draft:revisions[0], published_revision:report.published_revision_id ? revisions[0] : null});
    if (path.endsWith("/revisions") && request.method()==="GET") return reply(revisions);
    expect(request.headers()["x-csrf-token"]).toBe("local");
    expect(request.headers()["idempotency-key"]).toBeTruthy();
    expect(request.headers()["if-match"]).toBe(`"${report.lock_version}"`);
    if (path.endsWith("/revisions")) {
      revisions.unshift({...revisions[0],id:"second",revision_no:2,body_markdown:request.postDataJSON().body_markdown});
      report.lock_version++; report.current_draft_id="second";
      return reply({id:"second"},201);
    }
    if (path.endsWith("/publish")) {
      expect(request.postDataJSON().revision_id).toBe("second");
      report.lock_version++; report.published_revision_id="second"; return reply({id:"second"});
    }
    return route.fulfill({status:404});
  });
  await page.goto("/#/reports");
  await page.getByLabel("日报日期").fill(report.report_date);
  await page.getByRole("button",{name:"生成草稿"}).click();
  await expect(page.getByRole("heading",{name:"合成日报"})).toBeVisible();
  await page.getByText("编辑新版本",{exact:true}).click();
  await page.getByLabel("日报正文").fill("# 补充证据的合成日报");
  await page.getByRole("button",{name:"保存新版本"}).click();
  await expect(page.getByRole("heading",{name:"补充证据的合成日报"})).toBeVisible();
  await page.getByRole("button",{name:"发布当前版本"}).click();
  await expect(page.getByText(/已发布 · 正在查看第 2 版/)).toBeVisible();
  await page.getByRole("button",{name:"第 1 版"}).click();
  await expect(page.getByRole("heading",{name:"合成日报",exact:true})).toBeVisible();
});
