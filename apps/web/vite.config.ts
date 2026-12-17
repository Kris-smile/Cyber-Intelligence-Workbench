import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "localhost",
    port: 5173,
    strictPort: true,
    proxy: { "/api": process.env.CIW_API_TARGET ?? "http://127.0.0.1:8000" },
  },
  test: { include: ["src/**/*.test.ts"] },
});
