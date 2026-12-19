import type { AnalystObservation, DisclosureCheck, DisclosureEvidence, DisclosureObservation, PendingReportReview } from "./contracts";
import { DocumentActions } from "./document-preview";
import { Section, label, time } from "./shared";

export const officialSources: Record<string, string> = {
  osv: "OSV", nvd: "NIST NVD", cve_program: "CVE Program", github_advisory: "GitHub Advisory", cnvd: "CNVD", cnnvd: "CNNVD",
};

export function upstreamTimeLabel(source: string) {
  return source === "cnvd" || source === "cnnvd" ? "来源版本时间（可取发布日期）" : "上游更新时间";
}

const evidenceLocations: Record<string, string> = {
  cisa_ssvc: "CISA SSVC 评估时已公开 PoC",
  advisory_references: "公告引用栏目",
  nvd_references: "NVD 引用栏目",
  cna_references: "CNA 引用栏目",
  bulletin_summary: "公告摘要",
  bulletin_body: "公告正文",
  snapshot_field: "归一化快照字段",
  imported_observation: "导入记录中的披露声明",
};

export function locationLabel(location?: string | null) {
  return (location && evidenceLocations[location]) || "位置未标注";
}

export function observationLabel(item: DisclosureObservation) {
  const kind = item.kind === "poc" ? "PoC" : item.kind === "exp" ? "EXP" : "类型未注明";
  return `${kind} · ${label(item.status)}`;
}

export function ReviewLink({ observation }: { observation: AnalystObservation }) {
  return <a className="ciw-cell-description ciw-text-link" href={`#/ai-runs/${encodeURIComponent(observation.run_id)}`}>
    人工审核记录
  </a>;
}

export function AdvisoryLink({ url, source }: { url: string | null; source: string }) {
  if (!url) return <>{officialSources[source] ?? source}</>;
  let parsed: URL;
  try { parsed = new URL(url); } catch { return <>{source}</>; }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) return <>{source}</>;
  return <a className="ciw-text-link ciw-source-link" href={parsed.href} target="_blank" rel="noopener noreferrer">
    {parsed.hostname === "www.cert.org.cn" ? "CNCERT 公告" : officialSources[source] ?? source}<span aria-hidden="true"> ↗</span>
  </a>;
}

export function PlatformReferences({ platforms }: { platforms?: string[] }) {
  const names = (platforms ?? []).flatMap(key =>
    key === "github" ? ["GitHub"] : key === "exploit_db" ? ["Exploit-DB"] : []);
  return names.length ? <span className="ciw-cell-description">公告引用平台 · {names.join("、")}</span> : null;
}

type DisclosureProps = { items?: DisclosureEvidence[]; check?: DisclosureCheck };

function statusSummary(items: DisclosureEvidence[], kind: string, check?: DisclosureCheck) {
  const states = [...new Set(items.filter(item => item.kind === kind).map(item => label(item.status)))];
  if (states.length) return states.join("、");
  if (items.some(item => item.kind === "unknown")) return "未明确";
  if (!check || !check.total) return "未知";
  if (!check.reviewed) return "待核查";
  return "已查记录未提及";
}

function coverageLabel(check?: DisclosureCheck) {
  if (!check) return "核查覆盖未知";
  if (!check.total) return "暂无可核查的公告快照";
  const pending = Math.max(0, check.total - check.reviewed);
  const checked = `已核查 ${check.reviewed}/${check.total} 份快照`;
  const refs = check.references_checked > 0 ? ` · 已检查 ${check.references_checked} 份公告的引用栏目` : check.reviewed > 0 ? " · 仅核对已存声明" : "";
  return checked + (pending ? ` · ${pending} 份待核查` : "") + refs;
}

function DisclosureSummary({ items = [], check }: DisclosureProps) {
  return <>
    <div className="ciw-disclosure-states">
      <span>PoC · {statusSummary(items, "poc", check)}</span>
      <span>EXP · {statusSummary(items, "exp", check)}</span>
      {items.some(item => item.kind === "unknown") && <span>类型未注明 · {statusSummary(items, "unknown", check)}</span>}
    </div>
    <span className="ciw-cell-description">{coverageLabel(check)}</span>
  </>;
}

export function DisclosureCell({ items = [], check }: DisclosureProps) {
  const sources = new Map(items.map(item => [item.source_url, item]));
  const platforms = [...new Set(items.flatMap(item => item.reference_platforms ?? []))];
  return <>
    <DisclosureSummary items={items} check={check} />
    {sources.size > 0 && <div className="ciw-disclosure-citations">来源公告 · {[...sources].map(([url, item]) =>
      <AdvisoryLink key={url} source={item.source_key} url={url} />
    )}</div>}
    <PlatformReferences platforms={platforms} />
    {items.map(item => item.attribution === "analyst_review" &&
      <ReviewLink key={item.review_id} observation={item} />)}
  </>;
}

function unavailableReason(items: DisclosureEvidence[]) {
  const poc = items.filter(item => item.kind === "poc");
  if (poc.some(item => item.status === "reported")) return "来源提及 PoC，尚未明确其已公开。";
  if (poc.some(item => item.status === "withdrawn")) return "当前来源记录了 PoC 撤回，尚无其他公开依据。";
  if (items.some(item => item.kind === "unknown")) return "来源列出了相关材料，但未明确其为公开 PoC。";
  if (items.length && items.every(item => item.kind === "exp")) return "当前来源仅有 EXP 声明，尚无公开 PoC 依据。";
  return "当前没有公告声明或已采纳的审核记录表明 PoC 已公开。";
}

type ReportProps = DisclosureProps & {
  available: boolean;
  sourceHref: string;
  onInvalidated: () => void;
  href: string;
  pending?: PendingReportReview | null;
  nativeSnapshot?: string;
  linkedCve?: string | null;
};

export function ReportDisclosure({ items = [], check, available, href, sourceHref, onInvalidated, pending, nativeSnapshot, linkedCve }: ReportProps) {
  const example = check?.snapshot_id ?? nativeSnapshot;
  return <Section title="研究报告与披露依据">
    {available && items.some(item => item.kind === "poc" && item.status === "withdrawn") &&
      <p>仍有当前依据确认 PoC 已公开，报告继续可用。下表列出了各自的公开与撤回记录。</p>}
    {available ? <DocumentActions href={href} reportSource={sourceHref} onReportInvalidated={onInvalidated} title="研究报告（Markdown）" format="markdown" />
      : <p><strong>暂无研究报告。</strong>{unavailableReason(items)}</p>}
    {pending && <p>有一条关于公开 PoC 的 AI 建议待人工审核。{" "}
      <a className="ciw-text-link" href={`#/ai-runs/${encodeURIComponent(pending.run_id)}`}>查看待审建议</a> · {" "}
      <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(pending.snapshot_id)}`}>建议引用的快照</a>
    </p>}
    {linkedCve && <p>核查范围包括本公告及明示关联 {linkedCve} 的其他公告。</p>}
    <DisclosureSummary items={items} check={check} />
    {!items.length && example && <a className="ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(example)}`}>查看来源快照</a>}
    {items.length > 0 && <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table">
      <thead><tr><th scope="col">披露判断</th><th scope="col">公告来源</th><th scope="col">证据位置</th>
        <th scope="col">采集时间</th><th scope="col">核查时间</th><th scope="col">核查依据</th></tr></thead>
      <tbody>{items.map((item, index) => <tr key={`${item.snapshot_id}:${item.kind}:${item.status}:${index}`}>
        <td data-label="披露判断">{observationLabel(item)}<span className="ciw-cell-description">
          {item.attribution === "analyst_review" ? "人工确认" : "公告声明"}
        </span></td>
        <td data-label="公告来源">{nativeSnapshot && <span className="ciw-cell-description">
          {item.snapshot_id === nativeSnapshot ? "本公告" : "关联 CVE 的其他公告"}
        </span>}<AdvisoryLink source={item.source_key} url={item.source_url} />
          {item.snapshot_id && <a className="ciw-cell-description ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}`}>查看快照</a>}
        </td>
        <td data-label="证据位置">{locationLabel(item.evidence_location)}<PlatformReferences platforms={item.reference_platforms} /></td>
        <td data-label="采集时间">{time(item.fetched_at)}
          {item.upstream_updated_at && <span className="ciw-cell-description">{upstreamTimeLabel(item.source_key)} {time(item.upstream_updated_at)}</span>}
        </td>
        <td data-label="核查时间">{item.checked_at ? time(item.checked_at) : "尚无核查记录"}</td>
        <td data-label="核查依据">{item.attribution === "analyst_review" ? <><ReviewLink observation={item} />
          <span className="ciw-cell-description">审核人 {item.reviewed_by}</span></>
          : item.parser_version ? `解析器 ${item.parser_version}` : "—"}</td>
      </tr>)}</tbody>
    </table></div>}
  </Section>;
}

export function EditionLinks({ china }: { china: boolean }) {
  return <nav className="ciw-editions" aria-label="漏洞情报版本">
    <a href="#/vulnerabilities" aria-current={china ? undefined : "page"}>国际版</a>
    <a href="#/vulnerabilities/china" aria-current={china ? "page" : undefined}>中国版</a>
  </nav>;
}
