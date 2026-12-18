import { useEffect, useState } from "react";
import type { ReactNode } from "react";

import { ApiError, requestEnvelope } from "../api";
import type { Envelope } from "../api";

export type LoadState<T> =
  | { status: "loading" }
  | { status: "ready"; value: Envelope<T> }
  | { status: "error"; error: unknown };

export function useData<T>(path: string, refresh = 0, retainOnRefresh = false): LoadState<T> {
  const [result, setResult] = useState<{ path: string; refresh: number; state: LoadState<T> }>();
  useEffect(() => {
    const controller = new AbortController();
    requestEnvelope<T>(path, { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) setResult({ path, refresh, state: { status: "ready", value } });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setResult({ path, refresh, state: { status: "error", error } });
      });
    return () => controller.abort();
  }, [path, refresh]);
  if (result?.path === path && (result.refresh === refresh || (retainOnRefresh && result.state.status === "ready"))) {
    return result.state;
  }
  return { status: "loading" };
}

const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short",
});

export function time(value?: string | null) {
  if (!value) return "暂无";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : dateFormat.format(date);
}

const labels: Record<string, string> = {
  open: "进行中", in_review: "待审核", closed: "已关闭", patch: "补丁核查", configuration: "配置核查", inventory: "资产盘点",
  confirmed: "已确认", inconclusive: "证据不足", accepted: "已采纳", needs_changes: "需修改",
  high: "高危", critical: "严重", medium: "中危", low: "低危", none: "无", unknown: "未知",
  listed: "已收录", absent: "未收录", not_listed: "未收录",
  published: "已发布", reserved: "已预留", rejected: "已拒绝", withdrawn: "已撤回",
  reported: "已报告", public: "已公开", undisclosed: "未披露",
  disputed: "有分歧", asserted: "已声明", retracted: "已撤回",
  parsed: "已解析", unparsed: "待解析", unresolved: "待确认",
  pending: "待确认", available: "可用", unavailable: "不可用",
  active: "启用", proposed: "待确认", approved: "已确认", ambiguous: "有歧义",
  queued: "等待执行", dispatching: "派发中", dispatched: "已派发", running: "同步中",
  retry_wait: "等待重试", succeeded: "同步完成", failed: "失败",
};

export function label(value?: string | null) {
  return value ? labels[value.toLowerCase()] ?? value : "未知";
}

export function Badge({ value }: { value?: string | null }) {
  return <span className="ciw-pill" data-value={value?.toLowerCase()}>{label(value)}</span>;
}

export function ErrorNotice({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const apiError = error instanceof ApiError ? error : undefined;
  let message = "暂时无法读取数据。";
  switch (apiError?.status) {
    case 401: message = "会话已过期，请重新登录。"; break;
    case 403: message = "当前账号没有执行此操作的权限。"; break;
    case 404: message = "未找到该记录。"; break;
    case 400: case 422: message = "输入不符合要求，请检查字段和日期范围。"; break;
    case 412: message = "任务已被更新，请重新加载后再保存。"; break;
    case 409: message = "当前状态发生冲突，请刷新后重试。"; break;
    case 429: message = "请求过于频繁，请稍后重试。"; break;
    case 503: message = "后端依赖暂时不可用，请检查本地服务。"; break;
  }
  return (
    <div className="ciw-empty">
      <p role="alert">{message}</p>
      {apiError?.requestId && <p className="ciw-muted">请求 ID <code>{apiError.requestId}</code></p>}
      {onRetry && <button className="ciw-secondary" type="button" onClick={onRetry}>重新加载</button>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="ciw-empty">{children}</div>;
}

export function DataView<T>({ state, children, onRetry }: {
  state: LoadState<T>;
  children: (envelope: Envelope<T>) => ReactNode;
  onRetry?: () => void;
}) {
  if (state.status === "loading") return <p className="ciw-empty" role="status">正在读取…</p>;
  if (state.status === "error") return <ErrorNotice error={state.error} onRetry={onRetry} />;
  return children(state.value);
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="ciw-panel"><h2>{title}</h2>{children}</section>;
}

export function Definition({ values }: { values: [string, ReactNode][] }) {
  return (
    <dl className="ciw-definition">
      {values.map(([name, value]) => (
        <div key={name}><dt>{name}</dt><dd>{value ?? "—"}</dd></div>
      ))}
    </dl>
  );
}

export function ListPager({ next, hasPrevious, forward, back }: {
  next?: string | null;
  hasPrevious: boolean;
  forward: (cursor: string) => void;
  back: () => void;
}) {
  return (hasPrevious || next) && (
    <div className="ciw-pagination">
      <button className="ciw-secondary" type="button" disabled={!hasPrevious} onClick={back}>上一页</button>
      <button className="ciw-secondary" type="button" disabled={!next} onClick={() => next && forward(next)}>下一页</button>
    </div>
  );
}

export function queryString(filters: Record<string, string | undefined>) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value) search.set(key, value);
  return search.size ? `?${search}` : "";
}

export function usePagination() {
  const [history, setHistory] = useState<string[]>([]);
  return {
    cursor: history.at(-1),
    hasPrevious: history.length > 0,
    back: () => setHistory((previous) => previous.slice(0, -1)),
    forward: (cursor: string) => setHistory((previous) => [...previous, cursor]),
    reset: () => setHistory([]),
  };
}
