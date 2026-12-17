import type { AnalystObservation, DisclosureEvidence, DisclosureObservation } from "./contracts";
import { Empty, Section, label, time } from "./shared";

export const officialSources: Record<string, string> = {
  nvd: "NIST NVD", cve_program: "CVE Program", github_advisory: "GitHub Advisory", cnvd: "CNVD", cnnvd: "CNNVD",
};

export function upstreamTimeLabel(source: string) {
  return source === "cnvd" || source === "cnnvd" ? "来源版本时间（可取发布日期）" : "上游更新时间";
}

const evidenceLocations: Record<string, string> = {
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

export function AdvisoryLink({ url, source }: { url: string; source: string }) {
  let parsed: URL;
  try { parsed = new URL(url); } catch { return <>{source}</>; }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) return <>{source}</>;
  return <a className="ciw-text-link ciw-source-link" href={parsed.href} target="_blank" rel="noopener noreferrer">
    {parsed.hostname === "www.cert.org.cn" ? "CNCERT 公告" : officialSources[source] ?? source}<span aria-hidden="true"> ↗</span>
  </a>;
}

export function DisclosureCell({ items = [] }: { items?: DisclosureEvidence[] }) {
  if (!items.length) return <span className="ciw-muted" title="尚无公告证据">未知</span>;
  return <ul className="ciw-disclosures">{items.map((item, index) => (
    <li key={`${item.source_url}:${item.kind}:${item.status}:${index}`}>
      <span>{observationLabel(item)}</span>
      {item.attribution === "analyst_review" && <ReviewLink observation={item} />}
      <AdvisoryLink source={item.source_key} url={item.source_url} />
    </li>
  ))}</ul>;
}

export function DisclosureDetails({ items = [] }: { items?: DisclosureEvidence[] }) {
  return <Section title="PoC/EXP 披露依据">
    {items.length ? <div className="ciw-table-wrap"><table className="ciw-table">
      <thead><tr><th scope="col">披露判断</th><th scope="col">公告来源</th><th scope="col">证据位置</th>
        <th scope="col">采集时间</th><th scope="col">核查时间</th><th scope="col">核查依据</th></tr></thead>
      <tbody>{items.map((item, index) => <tr key={`${item.snapshot_id}:${item.kind}:${item.status}:${index}`}>
        <td>{observationLabel(item)}<span className="ciw-cell-description">
          {item.attribution === "analyst_review" ? "人工确认" : "公告声明"}
        </span></td>
        <td><AdvisoryLink source={item.source_key} url={item.source_url} />
          {item.snapshot_id && <a className="ciw-cell-description ciw-text-link" href={`#/source-snapshots/${encodeURIComponent(item.snapshot_id)}`}>查看快照</a>}
        </td>
        <td>{locationLabel(item.evidence_location)}</td>
        <td>{time(item.fetched_at)}
          {item.upstream_updated_at && <span className="ciw-cell-description">{upstreamTimeLabel(item.source_key)} {time(item.upstream_updated_at)}</span>}
        </td>
        <td>{item.checked_at ? time(item.checked_at) : "尚无核查记录"}</td>
        <td>{item.attribution === "analyst_review" ? <><ReviewLink observation={item} />
          <span className="ciw-cell-description">审核人 {item.reviewed_by}</span></>
          : item.parser_version ? `解析器 ${item.parser_version}` : "—"}</td>
      </tr>)}</tbody>
    </table></div> : <Empty>披露状态未知。当前收录的公告中暂无有效声明。</Empty>}
  </Section>;
}

export function EditionLinks({ china }: { china: boolean }) {
  return <nav className="ciw-editions" aria-label="漏洞情报版本">
    <a href="#/vulnerabilities" aria-current={china ? undefined : "page"}>国际版</a>
    <a href="#/vulnerabilities/china" aria-current={china ? "page" : undefined}>中国版</a>
  </nav>;
}
