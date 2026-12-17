import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";

import { ApiError, request } from "./api";
import type { Session } from "./api";
import { Button } from "./components/button";
import { Workbench } from "./intelligence/workbench";
import "./style.css";

const inputClass = "mt-2 block w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-2.5 focus:outline-2 focus:outline-teal-300";

function App() {
  const [session, setSession] = useState<Session>();
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    request<Session>("/session")
      .then(setSession)
      .catch((failure: unknown) => {
        if (!(failure instanceof ApiError && failure.status === 401)) setError("暂时无法连接工作台。");
      })
      .finally(() => setLoading(false));
  }, []);

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setPending(true);
    const fields = new FormData(event.currentTarget);
    try {
      setSession(await request<Session>("/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login: fields.get("login"), password: fields.get("password") }),
      }));
    } catch (failure) {
      const status = failure instanceof ApiError ? failure.status : 0;
      if (status === 401) setError("账号或口令错误。");
      else if (status === 429) setError("尝试次数过多，请稍后重试。");
      else setError("暂时无法登录，请检查服务状态。");
    } finally {
      setPending(false);
    }
  }

  async function logout(csrf: string) {
    setError("");
    setPending(true);
    try {
      await request<void>("/session", { method: "DELETE", headers: { "X-CSRF-Token": csrf } });
      setSession(undefined);
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) setSession(undefined);
      else setError("暂时无法退出，请稍后重试。");
    } finally {
      setPending(false);
    }
  }

  if (session && !loading) {
    return <Workbench session={session} pending={pending} error={error}
      onLogout={() => void logout(session.csrf_token)} />;
  }

  return (
    <main className="mx-auto flex min-h-dvh max-w-6xl items-center px-6 py-14 sm:px-12">
      <section className="w-full max-w-md">
        <h1 className="max-w-xs text-4xl font-semibold tracking-tight text-slate-50 sm:text-5xl">
          Cyber Intelligence Workbench
        </h1>
        <div className="mt-9 rounded-xl border border-slate-700 bg-slate-900 p-6 sm:p-8">
          {loading && <p role="status">正在检查会话…</p>}
          {!loading && (
            <form className="space-y-5" onSubmit={(event) => void login(event)}>
              <h2 className="text-xl font-semibold">登录</h2>
              <label className="block text-sm">账号<input className={inputClass} name="login" autoComplete="username" maxLength={120} required /></label>
              <label className="block text-sm">口令<input className={inputClass} type="password" name="password" autoComplete="current-password" maxLength={256} required /></label>
              <Button className="w-full" disabled={pending} type="submit">{pending ? "正在登录…" : "登录"}</Button>
            </form>
          )}
          {error && <p className="mt-4 text-sm text-rose-300" role="alert">{error}</p>}
        </div>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
