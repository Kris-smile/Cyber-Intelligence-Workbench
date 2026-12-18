import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError } from "../api";
import { ErrorNotice } from "./shared";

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

type DocumentProps = { href: string; title: string; format: "markdown" | "json" };

function PreviewDialog({ href, title, format, onClose }: DocumentProps & { onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<{ body: string } | { error: unknown }>();
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      const response = await fetch(href, { signal: controller.signal });
      if (!response.ok) throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      const body = format === "json" ? JSON.stringify(await response.json(), null, 2) : await response.text();
      if (!controller.signal.aborted) setResult({ body });
    }
    load().catch((error: unknown) => { if (!controller.signal.aborted) setResult({ error }); });
    return () => controller.abort();
  }, [href, format, retry]);

  return <dialog ref={dialog} className="ciw-document-dialog" aria-labelledby={titleId} onClose={event => { if (!event.currentTarget.open) onClose(); }}>
    <div className="ciw-document-header">
      <h2 id={titleId}>{title}</h2>
      <button type="button" className="ciw-secondary" autoFocus onClick={() => dialog.current?.close()}>关闭预览</button>
    </div>
    <div className="ciw-document-body" tabIndex={0} aria-label="预览正文" role="region">
      {!result ? <p role="status">正在读取文档…</p> : "error" in result
        ? <ErrorNotice error={result.error} onRetry={() => { setResult(undefined); setRetry(n => n + 1); }} />
        : format === "json" ? <pre>{result.body}</pre> : <MarkdownArticle body={result.body} />}
    </div>
  </dialog>;
}

export function DocumentActions({ href, title, format }: DocumentProps) {
  const [open, setOpen] = useState(false);
  return <div className="ciw-document-actions">
    <button className="ciw-text-link" type="button" aria-haspopup="dialog" onClick={() => setOpen(true)}>预览{title}</button>
    <a className="ciw-text-link" href={href} download aria-label={`下载${title}`}>下载</a>
    {open && <PreviewDialog key={href} href={href} title={title} format={format} onClose={() => setOpen(false)} />}
  </div>;
}
