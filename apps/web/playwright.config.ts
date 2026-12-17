import { defineConfig } from "@playwright/test";

const port = Number(process.env.CIW_E2E_PORT ?? "5173");
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid CIW_E2E_PORT");
const baseURL = `http://localhost:${port}`;

export default defineConfig({
  testDir: "./e2e",
  use: {
    baseURL,
    launchOptions: { executablePath: process.env.CIW_BROWSER_PATH },
  },
  webServer: {
    command: `npm run dev -- --port ${port}`,
    url: baseURL,
    reuseExistingServer: true,
  },
});
