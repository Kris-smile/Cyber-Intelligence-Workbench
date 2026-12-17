import { afterEach, expect, it, vi } from "vitest";
import { request } from "./api";

afterEach(() => vi.unstubAllGlobals());

it("unwraps the data envelope and accepts a 204 response", async () => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ data: { user: "analyst" } }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetch);
  await expect(request("/session")).resolves.toEqual({ user: "analyst" });
  await expect(request("/session", { method: "DELETE" })).resolves.toBeUndefined();
  expect(fetch).toHaveBeenLastCalledWith("/api/v1/session", { method: "DELETE" });
});

it("preserves the HTTP error status and request ID", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, {
    status: 401, headers: { "X-Request-ID": "synthetic-request" },
  })));
  await expect(request("/session")).rejects.toMatchObject({ status: 401, requestId: "synthetic-request" });
});
