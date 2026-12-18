import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError } from "../api";
import { ErrorNotice, time } from "./shared";

// The export templates use escaped text, inline code and named HTTPS advisory citations.
function literalText(value: string) {
  return value.replace(/\\([\\`*_\[\]#!|~])/g, "$1")
    .replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
}

function inlineContent(line: string) {
  const parts: ReactNode[] = [];
  const tokens = /\\.|`([^`]+)`|\[((?:\\.|[^\[\]\\])+)\]\(<(https:\/\/[^\s<>]+)>\)/g;
  let offset = 0;
  for (const token of line.matchAll(tokens)) {
    const [raw, code, caption, url] = token;
    parts.push(literalText(line.slice(offset, token.index)));
    if (code !== undefined) parts.push(<code key={token.index}>{code}</code>);
    else if (caption !== undefined) parts.push(
      <a key={token.index} className="ciw-text-link" href={url} target="_blank" rel="noopener noreferrer">{literalText(caption)}</a>
    );
    else parts.push(literalText(raw));
    offset = token.index! + raw.length;
  }
  parts.push(literalText(line.slice(offset)));
  return parts;
}

export function MarkdownArticle({ body }: { body: string }) {
  const sections = body.trimEnd().split(/\n\s*\n/);
  return <article className="ciw-article">{sections.map((section, i) => <div key={i}>
    {section.split("\n").map((line, j) => {
      if (line.startsWith("# ")) return <h2 key={j}>{inlineContent(line.slice(2))}</h2>;
      if (line.startsWith("## ")) return <h3 key={j}>{inlineContent(line.slice(3))}</h3>;
      if (line.startsWith("### ")) return <h4 key={j}>{inlineContent(line.slice(4))}</h4>;
      return <p key={j}>{inlineContent(line.replace(/^(\s*)- /, "$1• "))}</p>;
    })}
  </div>)}</article>;
}

type DocumentProps = { href: string; title: string; format: "markdown" | "json"; reportSource?: string; onReportInvalidated?: () => void };
type Snapshot = { snapshot_id: string; source_key: string; external_key: string };
type ReportPreview = { body: string; filename: string; identifier: string; generated_at: string; basis: string; snapshots: Snapshot[] };
type Preview = { body: string; filename: string; report?: ReportPreview; rule?: { cve_id?: string; revision: number } };
type DownloadState = "ready" | "checking" | "changed" | "unavailable" | "failed";

export function saveDocument(body: string, filename: string, format: "markdown" | "json") {
  const type = format === "json" ? "application/json" : "text/markdown;charset=utf-8";
  const url = URL.createObjectURL(new Blob([body], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function loadPreview({ href, format, reportSource }: DocumentProps, signal: AbortSignal): Promise<Preview> {
  const url = new URL(href, window.location.origin);
  if (reportSource) url.searchParams.set("preview", "true");
  const response = await fetch(url, { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  if (reportSource) {
    const report: ReportPreview = await response.json();
    if (!/^[0-9a-f]{64}$/.test(report.basis) || typeof report.body !== "string" || !Array.isArray(report.snapshots)) {
      throw new Error("Invalid report preview");
    }
    return { body: report.body, filename: report.filename, report };
  }
  const filename = /filename="([^"]+)"/i.exec(response.headers.get("Content-Disposition") ?? "")?.[1];
  if (format === "json") {
    const rule = await response.json();
    return { body: JSON.stringify(rule, null, 2), filename: filename ?? "inventory-rule.json", rule };
  }
  return { body: await response.text(), filename: filename ?? "research-digest.md" };
}

function PreviewDialog({ href, title, format, reportSource, onClose, onUnavailable }: DocumentProps & {
  onClose: () => void; onUnavailable: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const verification = useRef<AbortController | null>(null);
  const titleId = useId();
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<Preview | { error: unknown }>();
  const [download, setDownload] = useState<DownloadState>("ready");
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => { verification.current?.abort(); element.close(); };
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    loadPreview({ href, format, title, reportSource }, controller.signal).then(data => {
      if (!controller.signal.aborted) setResult(data);
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      if (reportSource && error instanceof ApiError && error.status === 404) {
        setDownload("unavailable");
        onUnavailable();
      } else setResult({ error });
    });
    return () => controller.abort();
  }, [href, format, title, reportSource, retry, onUnavailable]);

  function reload() { setResult(undefined); setDownload("ready"); setRetry(n => n + 1); }
  async function downloadVersion(document: Preview) {
    if (!document.report) {
      saveDocument(document.body, document.filename, format);
      return;
    }
    if (verification.current) return;
    const controller = new AbortController();
    verification.current = controller;
    setDownload("checking");
    try {
      const url = new URL(href, window.location.origin);
      url.searchParams.set("verify_basis", document.report.basis);
      const response = await fetch(url, { signal: controller.signal, cache: "no-store" });
      if (controller.signal.aborted || !dialog.current?.open) return;
      if (response.status === 412) { setDownload("changed"); return; }
      if (response.status === 404) { setDownload("unavailable"); onUnavailable(); return; }
      if (response.status !== 204) throw new Error("Report verification failed");
      saveDocument(document.body, document.filename, format);
      setDownload("ready");
    } catch {
      if (!controller.signal.aborted) setDownload("failed");
    } finally { verification.current = null; }
  }

  const doc = result && "body" in result ? result : undefined;
  const invalid = download === "unavailable" || download === "changed";
  const source = doc?.report?.snapshots[0];
  const sourceHref = source ? "#/source-snapshots/" + encodeURIComponent(source.snapshot_id) : reportSource;
  return <dialog ref={dialog} className="ciw-document-dialog" aria-labelledby={titleId}
    onClose={event => { if (!event.currentTarget.open) onClose(); }}>
    <div className="ciw-document-header">
      <h2 id={titleId}>{title}</h2>
      <button type="button" className="ciw-secondary" autoFocus onClick={() => dialog.current?.close()}>关闭预览</button>
    </div>
    <div className="ciw-document-body" tabIndex={0} aria-label="预览正文" role="region">
      {download === "changed" && <div role="status"><p>报告依据已更新，请重新预览后下载。</p>
        <button className="ciw-secondary" type="button" onClick={reload}>重新预览最新版</button></div>}
      {download === "unavailable" && <div role="status"><p>当前来源已不支持生成这份报告。</p>
        <a className="ciw-text-link" href={sourceHref} onClick={() => dialog.current?.close()}>{source ? "查看预览依据快照" : "查看来源记录"}</a></div>}
      {!invalid && (!result ? <p role="status">正在读取文档…</p> : "error" in result
        ? <ErrorNotice error={result.error} onRetry={reload} />
        : <>
          {result.report && <><p>{result.report.identifier} · 生成时间 {time(result.report.generated_at)}</p>
            <details className="ciw-expand"><summary>依据快照（{result.report.snapshots.length}）</summary>
              <ul>{result.report.snapshots.map(s => <li key={s.snapshot_id}>
                <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(s.snapshot_id)}`}>
                  {s.source_key} · {s.external_key} · {s.snapshot_id}</a></li>)}</ul>
            </details></>}
          {result.rule && <p>{result.rule.cve_id} 资产清单规则 · 第 {result.rule.revision} 版</p>}
          {format === "json" ? <pre>{result.body}</pre> : <MarkdownArticle body={result.body} />}
        </>)}
    </div>
    {doc && !invalid && <div className="ciw-document-footer">
      {download === "failed" && <span role="alert">版本核对失败，请重试。</span>}
      <button className="ciw-primary" type="button" disabled={download === "checking"} onClick={() => downloadVersion(doc)}>
        {download === "checking" ? "正在核对版本…" : "下载此版本"}</button>
    </div>}
  </dialog>;
}

export function DocumentActions(props: DocumentProps) {
  const actions = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [unavailable, setUnavailable] = useState(false);
  const markUnavailable = useCallback(() => setUnavailable(true), []);
  function close() {
    setOpen(false);
    if (unavailable) {
      // The original trigger was removed. Return focus to the refreshed report section or library record.
      const parent = actions.current?.closest<HTMLElement>("section, tr");
      if (parent) { parent.tabIndex = -1; parent.focus(); }
      props.onReportInvalidated?.();
    }
  }
  return <div ref={actions} className="ciw-document-actions">
    {unavailable ? <a className="ciw-text-link" href={props.reportSource}>查看来源记录</a> : <>
      <button className="ciw-text-link" type="button" aria-haspopup="dialog" onClick={() => setOpen(true)}>预览{props.title}</button>
      <a className="ciw-text-link" href={props.href} download aria-label={`下载${props.title}`}>下载</a>
    </>}
    {open && <PreviewDialog {...props} key={props.href} onClose={close} onUnavailable={markUnavailable} />}
  </div>;
}
