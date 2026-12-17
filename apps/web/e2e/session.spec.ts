import { expect, test } from "@playwright/test";

test("user can sign in and sign out through the same-origin UI", async ({ page }) => {
  const login = process.env.CIW_E2E_LOGIN;
  const password = process.env.CIW_E2E_PASSWORD;
  if (!login || !password) throw new Error("Set CIW_E2E_LOGIN and CIW_E2E_PASSWORD for the test account");

  await page.goto("/");
  await page.getByLabel("账号").fill(login);
  await page.getByLabel("口令").fill(password);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("heading", { name: "总览仪表盘", exact: true })).toBeVisible();

  await page.reload();
  await expect(page.getByText(`已登录 · ${login}`)).toBeVisible();
  await page.getByRole("button", { name: "退出登录" }).click();
  await expect(page.getByRole("button", { name: "登录", exact: true })).toBeVisible();
});
