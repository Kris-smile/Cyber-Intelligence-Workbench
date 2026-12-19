import { useState } from "react";
import { DataView, Empty, Section, time, useData } from "./shared";

type Month = { month: string; window_end: string; auto_sync_enabled: boolean; total: number | null;
  completed_at: string | null; last_error: string | null; next_attempt_at: string;
  checked: number; poc: number; exp: number; untyped: number };

const errors: Record<string, string> = {
  source_rate_limited: "上游限流", source_network_error: "网络连接失败", source_http_error: "上游服务异常",
  source_invalid_pagination: "上游分页变化", history_page_shift: "目录变化，重新核对本月",
  source_quota_unavailable: "请求配额服务不可用", source_record_mismatch: "公告日期不在本月范围",
};

export function NvdHistory() {
  const [refresh, setRefresh] = useState(0);
  const [limit, setLimit] = useState(12);
  const state = useData<Month[]>("/sources/nvd/history", refresh, true);
  return <Section title="按月补采 NVD 公告">
    <p className="ciw-reading">从启动月份按 NVD 首次发布日期逐月向前（UTC）。PoC、EXP 和类型未明分别统计公告引用中有相应标记的 CVE，可重叠。公开状态以漏洞详情的来源证据为准。</p>
    <button className="ciw-secondary" type="button" onClick={() => setRefresh(n => n + 1)}>刷新月度进度</button>
    <DataView state={state} onRetry={() => setRefresh(n => n + 1)}>{({ data }) => data.length ? <>
      <div className="ciw-table-wrap"><table className="ciw-table ciw-mobile-table"><thead><tr>
        <th scope="col">发布月（UTC）</th><th scope="col">核查进度</th><th scope="col">已核查 CVE</th>
        <th scope="col">PoC 提及</th><th scope="col">EXP 提及</th><th scope="col">类型未明</th>
      </tr></thead><tbody>{data.slice(0, limit).map(row => <tr key={row.month}>
        <td data-label="发布月（UTC）">{row.month.slice(0, 7)}
          <span className="ciw-cell-description">截至 {new Date(row.window_end).toISOString().slice(0, 19).replace("T", " ")} UTC</span></td>
        <td data-label="核查进度">{row.completed_at ? (row.total === 0 ? "已完成 · 无公告" : "已完成")
          : row.auto_sync_enabled === false ? "自动采集已暂停" : row.last_error ? (errors[row.last_error] ?? "读取失败")
          : row.total === null ? "等待首批结果" : "本月采集中"}
          {row.last_error && row.auto_sync_enabled !== false && <span className="ciw-cell-description">计划重试 {time(row.next_attempt_at)}</span>}</td>
        <td data-label="已核查 CVE">{row.checked} / {row.total ?? "待上游返回"}</td>
        <td data-label="PoC 提及">{row.poc}</td><td data-label="EXP 提及">{row.exp}</td>
        <td data-label="类型未明">{row.untyped}</td>
      </tr>)}</tbody></table></div>
      {data.length > limit && <button className="ciw-secondary" type="button" onClick={() => setLimit(n => n + 12)}>显示更早月份</button>}
    </> : <Empty>尚无月度记录。开启自动采集后，历史采集服务会从当前月开始。</Empty>}</DataView>
  </Section>;
}
