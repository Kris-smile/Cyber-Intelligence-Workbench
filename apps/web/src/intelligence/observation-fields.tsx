export function ObservationFields({ onObservedChange }: { onObservedChange?: () => void }) {
  return <>
    <label>验证方法<select name="method"><option value="patch">补丁核查</option><option value="configuration">配置核查</option><option value="inventory">资产盘点</option></select></label>
    <label>观察时间<input name="observed" type="datetime-local" step="1" onChange={onObservedChange} required /></label>
    <label>环境摘要<textarea required name="environment" maxLength={1800} /></label>
    <label>验证结果<select name="outcome"><option value="inconclusive">证据不足</option><option value="confirmed">已确认</option><option value="failed">未通过</option></select></label>
    <label>证据摘要<textarea required name="evidence" maxLength={2400} /></label>
  </>;
}
