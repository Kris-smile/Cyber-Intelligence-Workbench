import { useRef, useState } from "react";
import { ApiError, request } from "../api";
import type { Session } from "../api";

export function useCommand(session: Session) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();
  const attempt = useRef<{ body: string; path: string; key: string }>(undefined);
  const busy = useRef(false);

  async function submit<T>(path: string, payload: unknown, etag?: number, method = etag === undefined ? "POST" : "PATCH"): Promise<T | undefined> {
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setError(undefined);
    const body = JSON.stringify(payload);
    if (!attempt.current || attempt.current.body !== body || attempt.current.path !== path) {
      attempt.current = { path, body, key: crypto.randomUUID() };
    }
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json", "X-CSRF-Token": session.csrf_token };
      if (method === "POST") headers["Idempotency-Key"] = attempt.current.key;
      if (etag !== undefined) headers["If-Match"] = `"${etag}"`;
      const data = await request<T>(path, { method, body, headers });
      attempt.current = undefined;
      return data;
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) attempt.current = undefined;
      setError(failure);
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return { pending, error, submit };
}

export function formText(fields: FormData, name: string) {
  return String(fields.get(name) ?? "").trim();
}
