import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { init, use } from "echarts/core";
import { BarChart } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { Button } from "../components/button";
import { DataView, Section, label, queryString, useData } from "./shared";
import { formText } from "./commands";

use([BarChart, GridComponent, TooltipComponent, CanvasRenderer]);

type Point = { date: string; count: number };
type Trend = { points: Point[]; bucket: string; metric: string; timezone: string };
const metricName: Record<string, string> = { new_cves: "新增 CVE", updated_cves: "更新 CVE" };

function localDate(offset: number) {
  const date = new Date();
  date.setDate(date.getDate() + offset);
  return [date.getFullYear(), String(date.getMonth() + 1).padStart(2, "0"), String(date.getDate()).padStart(2, "0")].join("-");
}

function Chart({ data }: { data: Trend }) {
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!container.current) return;
    const chart = init(container.current);
    chart.setOption({
      animation: false, color: ["#8ce1ca"], textStyle: { color: "#a4b1b9" },
      tooltip: { trigger: "axis", renderMode: "richText" },
      grid: { top: 20, right: 24, bottom: 35, left: 60 },
      xAxis: { type: "category", data: data.points.map((p) => p.date) },
      yAxis: { type: "value", minInterval: 1, splitLine: { lineStyle: { color: "#2b3943" } } },
      series: [{ name: metricName[data.metric], type: "bar", barMaxWidth: 50, data: data.points.map((p) => p.count) }],
    });
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(container.current);
    return () => { observer.disconnect(); chart.dispose(); };
  }, [data]);
  return <div className="ciw-trend-chart" ref={container} role="img" aria-label={`${metricName[data.metric]}趋势图，详细数值见数据表。`} />;
}

export default function TrendsView() {
  const [refresh, setRefresh] = useState(0);
  const [query, setQuery] = useState(() => ({
    from: localDate(-6), to: localDate(1), metric: "new_cves", bucket: "day",
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, severity: "", ecosystem: "", component_id: "",
  }));
  const [formVersion, setFormVersion] = useState(0);
  const state = useData<Trend>(`/trends${queryString(query)}`, refresh);
  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setQuery({
      from: formText(fields, "from"), to: formText(fields, "to"), metric: formText(fields, "metric"),
      bucket: formText(fields, "bucket"), timezone: query.timezone,
      severity: formText(fields, "severity"), ecosystem: formText(fields, "ecosystem"),
      component_id: formText(fields, "component_id"),
    });
  }
  return <>
    <nav className="ciw-operation-links" aria-label="关联趋势"><a href="#/components/hotspots">查看组件热点排行 →</a></nav>
    <div className="ciw-report-controls" role="group" aria-label="趋势时间范围">
      {[7, 30].map(days => <button key={days} type="button" className="ciw-secondary"
        aria-pressed={query.from === localDate(1 - days) && query.to === localDate(1)}
        onClick={() => {
          setQuery(previous => ({ ...previous, from: localDate(1 - days), to: localDate(1) }));
          setFormVersion(n => n + 1);
        }}>最近 {days} 天</button>)}
    </div>
    <form className="ciw-filters" onSubmit={filter} key={formVersion}>
      <label>起始日期<input type="date" name="from" required defaultValue={query.from} /></label>
      <label>截止日期（不含）<input type="date" name="to" required defaultValue={query.to} /></label>
      <label>指标<select name="metric" defaultValue={query.metric}><option value="new_cves">新增 CVE</option><option value="updated_cves">更新 CVE</option></select></label>
      <label>汇总周期<select name="bucket" defaultValue={query.bucket}><option value="day">按日</option><option value="week">按周</option></select></label>
      <label>严重性<select name="severity" defaultValue={query.severity}><option value="">全部</option>
        {["critical", "high", "medium", "low", "none", "unknown"].map((s) =>
          <option key={s} value={s}>{label(s)}</option>)}</select></label>
      <label>组件生态<select name="ecosystem" defaultValue={query.ecosystem}><option value="">全部</option>
        <option value="maven">Maven</option><option value="composer">Composer</option></select></label>
      <label>组件 ID<input name="component_id" defaultValue={query.component_id} placeholder="可选，组件详情页中的 UUID"
        pattern="[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}" /></label>
      <Button className="ciw-primary">查询</Button>
    </form>
    <DataView state={state} onRetry={() => setRefresh((n) => n + 1)}>{({ data }) =>
      <Section title={metricName[data.metric]}>
        <p className="ciw-window">国际版 CVE · {data.timezone} · {data.metric === "new_cves" ? "按本地首次观察时间统计" : "按本地修订时间统计"}</p>
        <Chart data={data} />
        <details className="ciw-expand"><summary>查看数据表</summary>
          <div className="ciw-table-wrap"><table className="ciw-table"><thead><tr><th>周期起始</th><th>{metricName[data.metric]}</th></tr></thead>
            <tbody>{data.points.map((p) => <tr key={p.date}><td>{p.date}</td><td>{p.count}</td></tr>)}</tbody>
          </table></div>
        </details>
      </Section>
    }</DataView>
  </>;
}
