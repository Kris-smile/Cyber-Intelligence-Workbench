import { useState } from "react";
import type { Session } from "../api";
import { Button } from "../components/button";
import { useCommand } from "./commands";
import type { DisclosureExcerpt } from "./contracts";
import { locationLabel } from "./editions";
import { DataView, Empty, ErrorNotice, useData } from "./shared";

type Profile = { key: string; model_id: string };

export function DisclosureSubmission({ excerpts, session }: { excerpts: DisclosureExcerpt[]; session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const profiles = useData<Profile[]>("/model-profiles", refresh);
  const [index, setIndex] = useState(0);
  const [consent, setConsent] = useState(false);
  const cmd = useCommand(session);
  const excerpt = excerpts[index];
  return <form className="ciw-form" onSubmit={async (event) => {
    event.preventDefault();
    if (!consent || profiles.status !== "ready" || !profiles.value.data.length) return;
    const run = await cmd.submit<{ id: string }>("/ai-runs", {
      agent_key: "disclosure_suggestion", model_profile_key: profiles.value.data[0].key,
      snapshot_id: excerpt.snapshot_id, excerpt_id: excerpt.id, excerpt_consent: true,
    });
    if (run) window.location.hash = `/ai-runs/${encodeURIComponent(run.id)}`;
  }}>
    <label>公告摘录<select value={index} onChange={(event) => {
      setIndex(Number(event.target.value)); setConsent(false);
    }}>{excerpts.map((item, i) => <option key={item.id} value={i}>
      {locationLabel(item.locator)}{excerpts.length > 1 ? ` · ${item.value.slice(0, 24)}` : ""}
    </option>)}</select></label>
    <blockquote className="ciw-quote">{excerpt.value}</blockquote>
    <DataView state={profiles} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) => data.length ? <>
      <label className="ciw-consent"><input type="checkbox" checked={consent}
        onChange={(event) => setConsent(event.target.checked)} required />我已核对摘录并同意将其发送给模型 {data[0].model_id}。</label>
      <Button className="ciw-primary" disabled={cmd.pending || !consent}>提交披露建议分析</Button>
    </> : <Empty>模型未启用。可在本地查看摘录和已有审核记录。</Empty>}</DataView>
    {cmd.error !== undefined && <ErrorNotice error={cmd.error} />}
  </form>;
}
