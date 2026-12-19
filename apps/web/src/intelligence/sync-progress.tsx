import type { SyncJob } from "./contracts";
import { label, time } from "./shared";

const syncErrors: Record<string, string> = {
  source_rate_limited: "上游限制了请求频率",
  source_network_error: "网络连接失败",
  source_http_error: "上游服务返回错误",
  source_response_too_large: "上游响应超过大小限制",
  source_address_blocked: "上游地址不符合来源配置",
  source_url_blocked: "上游链接不符合来源配置",
  source_unsupported_encoding: "上游返回了不支持的编码",
  source_commit_history_gap: "增量更新缺少中间版本",
  source_catalog_regressed: "上游目录版本回退",
  source_incomplete_catalog: "上游返回的目录不完整",
  source_incomplete_delta: "上游增量记录不完整",
  source_invalid_cursor: "同步断点无效",
  source_invalid_pagination: "上游分页信息无效",
  source_invalid_json: "上游返回的 JSON 格式无效",
  source_invalid_schema: "上游数据结构无法识别",
  source_record_missing: "上游缺少预期的公告",
  source_record_mismatch: "上游公告与请求编号不符",
  source_invalid_inventory: "待核对的漏洞清单格式无效",
  lease_expired: "工作任务超时",
  source_cursor_changed: "来源断点已更新",
  source_not_registered: "来源尚未登记",
};

export function SyncProgress({ job }: { job: SyncJob }) {
  const result = job.result_ref;
  const succeeded = job.state === "succeeded";
  const partial = succeeded && result?.complete === false && !result.stale;
  const stateText = !succeeded ? label(job.state) : result?.stale ? "保留已有版本"
    : partial ? "本轮待续采" : result?.complete ? "本轮已完成" : "批次已结束";
  const saved = result?.saved_at;
  return <div className="ciw-sync-progress" role="status">
    <span className="ciw-pill" data-value={partial ? "pending" : job.state}>{stateText}</span>
    {result?.stale && <span>上游版本早于已存版本</span>}
    {result && !result.stale && Number.isInteger(result.pages) && Number.isInteger(result.records) &&
      <span>本次任务已处理 {result.pages} 页 · {result.records} 条记录</span>}
    {saved && <span>最近保存 {time(saved)}</span>}
    {!saved && succeeded && job.finished_at && <span>批次结束 {time(job.finished_at)}</span>}
    {job.last_error_code && <span>{syncErrors[job.last_error_code] ?? "同步发生错误"}
      <code className="ciw-cell-description">{job.last_error_code}</code></span>}
    {job.state === "retry_wait" && job.run_after && <span>计划重试 {time(job.run_after)}</span>}
  </div>;
}
