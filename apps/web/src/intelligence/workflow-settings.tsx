import { useState } from "react";
import type { FormEvent } from "react";

import type { Session } from "../api";
import { Button } from "../components/button";
import { formText, useCommand } from "./commands";
import { DataView, Definition, Empty, ErrorNotice, ListPager, Section, queryString, time, useData, usePagination } from "./shared";

type ModelProfile = { key: string; model_id: string; config_version: string };

type Settings = {
  timezone: string;
  daily_time: string;
  schedule_enabled: boolean;
  intel_auto_sync: boolean;
  auto_triage_enabled: boolean;
  auto_triage_ready: boolean;
  next_daily_due_at: string | null;
  notifications_enabled: boolean;
  notification_configured: boolean;
  settings_version: number;
};

const deliveryStates = {
  pending: "等待投递", accepted: "等待发送确认", confirmed: "已确认发送", failed: "投递失败", unknown: "结果未知",
};

type Delivery = {
  id: string;
  report_id: string;
  report_date: string;
  delivery_generation: number;
  state: keyof typeof deliveryStates;
  updated_at: string;
  last_error_code: string | null;
  provider_ref: string | null;
};

function SettingsForm({ settings, session, saved, editing, reload }: {
  settings: Settings; session: Session; saved: () => void; editing: () => void; reload: () => void;
}) {
  const cmd = useCommand(session);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const payload = {
      timezone: formText(fields, "timezone"), daily_time: formText(fields, "daily_time"),
      intel_auto_sync: fields.has("intel_auto_sync"),
      auto_triage_enabled: fields.has("auto_triage_enabled"),
      schedule_enabled: fields.has("schedule_enabled"), notifications_enabled: fields.has("notifications_enabled"),
    };
    const changes = Object.fromEntries(Object.entries(payload).filter(([k, value]) => settings[k as keyof typeof payload] !== value));
    if (!Object.keys(changes).length) return;
    const result = await cmd.submit<Settings>("/settings", changes, settings.settings_version);
    if (result) saved();
  }
  return <>
    <form className="ciw-form" onSubmit={submit} onChange={editing}>
      <label className="ciw-consent"><input type="checkbox" name="intel_auto_sync" defaultChecked={settings.intel_auto_sync} />按来源周期自动采集</label>
      <label className="ciw-consent"><input type="checkbox" name="auto_triage_enabled" defaultChecked={settings.auto_triage_enabled}
        disabled={!settings.auto_triage_ready && !settings.auto_triage_enabled} />自动研判最近 24 小时内修订的 P1 / P2 漏洞</label>
      {!settings.auto_triage_ready && <p className="ciw-muted">启用自动研判前，请配置工作区模型。</p>}
      <label>统计时区<input name="timezone" required maxLength={64} defaultValue={settings.timezone} placeholder="Asia/Shanghai" /></label>
      <label className="ciw-consent"><input name="schedule_enabled" type="checkbox" defaultChecked={settings.schedule_enabled} />每天生成前一日的草稿</label>
      <label>每日生成时间<input name="daily_time" type="time" step="60" required defaultValue={settings.daily_time} /></label>
      <label className="ciw-consent"><input name="notifications_enabled" type="checkbox" defaultChecked={settings.notifications_enabled}
        disabled={!settings.notification_configured && !settings.notifications_enabled} />发布日报后推送到 Telegram</label>
      {!settings.notification_configured && <p className="ciw-muted">启用推送前，请在部署环境配置 n8n 通知连接。</p>}
      <Button className="ciw-primary" disabled={cmd.pending}>{cmd.pending ? "正在保存…" : "保存设置"}</Button>
    </form>
    {cmd.error !== undefined && <ErrorNotice error={cmd.error} onRetry={reload} />}
  </>;
}

function RetryDelivery({ delivery, session, refresh }: { delivery: Delivery; session: Session; refresh: () => void }) {
  const cmd = useCommand(session);
  const [evidence, setEvidence] = useState("");
  async function retry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!evidence.trim()) return;
    const result = await cmd.submit<{ job_id: string }>(`/notifications/${encodeURIComponent(delivery.id)}/retry`, {
      generation: delivery.delivery_generation, unsent_evidence: evidence.trim(),
    });
    if (result) refresh();
  }
  return <details className="ciw-expand"><summary>重新投递</summary>
    <form className="ciw-form" onSubmit={retry}>
      <label>已核实未发送的依据<textarea required maxLength={400} value={evidence} onChange={event => setEvidence(event.target.value)} /></label>
      <Button className="ciw-secondary" disabled={cmd.pending || !evidence.trim()}>提交重试</Button>
    </form>
    {cmd.error !== undefined && <ErrorNotice error={cmd.error} onRetry={refresh} />}
  </details>;
}

function DeliveryHistory({ session }: { session: Session }) {
  const pager = usePagination();
  const [refresh, setRefresh] = useState(0);
  const history = useData<Delivery[]>(`/notifications${queryString({ cursor: pager.cursor })}`, refresh);
  const reload = () => setRefresh(n => n + 1);
  return <Section title="Telegram 投递记录">
    <button type="button" className="ciw-secondary" onClick={reload}>刷新投递状态</button>
    <DataView state={history} onRetry={reload}>{({ data, next_cursor }) => <>
      {data.length ? <div className="ciw-table-wrap"><table className="ciw-table">
        <thead><tr><th scope="col">日报日期</th><th scope="col">投递轮次</th><th scope="col">状态</th><th scope="col">更新时间</th><th scope="col">操作</th></tr></thead>
        <tbody>{data.map(d => <tr key={d.id}>
          <td><a className="ciw-id" href={`#/reports/${encodeURIComponent(d.report_id)}`}>{d.report_date}</a></td>
          <td>{d.delivery_generation}</td>
          <td>{deliveryStates[d.state]}{d.last_error_code && <code className="ciw-cell-description">{d.last_error_code}</code>}
            {d.provider_ref && <span className="ciw-cell-description">消息 ID {d.provider_ref}</span>}</td>
          <td>{time(d.updated_at)}</td>
          <td>{d.state === "failed" || d.state === "unknown"
            ? <RetryDelivery key={d.delivery_generation} delivery={d} session={session} refresh={reload} /> : "—"}</td>
        </tr>)}</tbody></table></div> : <Empty>暂无 Telegram 投递记录。</Empty>}
      <ListPager next={next_cursor} {...pager} />
    </>}</DataView>
  </Section>;
}

export function WorkflowSettings({ session }: { session: Session }) {
  const [refresh, setRefresh] = useState(0);
  const [saved, setSaved] = useState(false);
  const profiles = useData<ModelProfile[]>("/model-profiles", refresh);
  const settings = useData<Settings>("/settings", refresh);
  const reload = () => setRefresh(n => n + 1);
  const admin = session.user.role === "admin";
  return <>
    <Section title="研判、日报与通知">
      <DataView state={settings} onRetry={reload}>{({ data }) => <>
        {admin ? <SettingsForm key={data.settings_version} settings={data} session={session} reload={reload} editing={() => setSaved(false)}
          saved={() => { setSaved(true); reload(); }} /> : <Definition values={[
            ["情报自动采集", data.intel_auto_sync ? "已启用" : "已关闭"], ["漏洞自动研判", data.auto_triage_enabled ? "已启用" : "已关闭"], ["统计时区", data.timezone], ["每日生成时间", data.schedule_enabled ? data.daily_time : "定时生成已关闭"],
            ["发布后推送到 Telegram", data.notifications_enabled ? "已启用" : "已关闭"],
          ]} />}
        {data.next_daily_due_at && <p className="ciw-window">下次生成草稿 · {time(data.next_daily_due_at)}</p>}
        {saved && <p role="status">设置已保存。</p>}
      </>}</DataView>
    </Section>
    <Section title="模型配置">
      <DataView state={profiles} onRetry={reload}>{({ data }) => data.length ? data.map(profile =>
        <Definition key={profile.key} values={[["当前模型", profile.model_id], ["配置版本", <code>{profile.config_version}</code>]]} />)
        : <p className="ciw-muted">模型未启用。可在部署环境设置 CIW_AI_ENABLED、CIW_AI_ENDPOINT 和 CIW_AI_MODEL。</p>
      }</DataView>
    </Section>
    <Section title="情报数据源">
      <a className="ciw-text-link" href="#/sources">管理数据源与同步任务 →</a>
    </Section>
    {admin && <DeliveryHistory session={session} />}
  </>;
}
