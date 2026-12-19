import { lazy, Suspense, useEffect, useState } from "react";
import type { Session } from "../api";
import { ArtifactsView } from "./poc-catalog";
import { catalogHref, readCatalogLocation } from "./poc-catalog-location";
import { ComponentHotspots, ComponentsView, VulnerabilitiesView } from "./catalogs";
import { DashboardView } from "./dashboard";
import { ArtifactView, ComponentView, SnapshotView, VulnerabilityView } from "./details";
import { Empty } from "./shared";
import { ReviewSnapshots } from "./review-snapshots";
import { readReviewLocation, reviewHref } from "./review-location";
import { SourcesView } from "./sources";

import { AnalysisDetail, AnalysisView } from "./analysis";
import { ResearchLibrary } from "./research-library";
import { ResearchDetail, ResearchView } from "./research";
import { ChinaDetail, ChinaView } from "./china";
import { ResearchDigestView } from "./research-digest";
import { DigestArchives } from "./digest-archives";
import { ReportsView, ReportDetail } from "./reports";
import { WorkflowSettings } from "./workflow-settings";
import { EditionLinks } from "./editions";

const TrendsView = lazy(() => import("./trends"));

const sections = {
  dashboard: "总览仪表盘",
  vulnerabilities: "漏洞情报中心",
  "public-artifacts": "PoC / EXP 中心",
  components: "组件情报中心",
  "ai-runs": "AI 分析中心",
  "research-tasks": "修复验证中心",
  trends: "热点趋势中心",
  reports: "每日情报日报",
  sources: "自动化工作流",
  settings: "系统设置",
};

type SectionKey = keyof typeof sections;
type Route = { section: SectionKey; query?: string; id?: string; snapshot?: boolean; china?: boolean; revision?: string; newTaskCve?: string } | { section: "missing" };

function location(): Route {
  const hash = window.location.hash;
  if (!hash || hash === "#/") return { section: "dashboard" };
  if (!hash.startsWith("#/")) return { section: "missing" };
  const separator = hash.indexOf("?");
  const query = separator < 0 ? "" : hash.slice(separator + 1);
  const path = separator < 0 ? hash : hash.slice(0, separator);
  const [section, ...parts] = path.slice(2).split("/");
  try {
    if (section === "vulnerabilities" && parts[0] === "china" && parts.length <= 2) {
      return { section, china: true, id: parts[1] ? decodeURIComponent(parts[1]) : undefined };
    }
    if (section === "research-tasks" && parts.length === 2 && parts[0] === "new" && /^CVE-\d{4}-\d{4,23}$/.test(parts[1])) {
      return { section, newTaskCve: parts[1] };
    }
    if (section === "reports" && parts.length === 3 && parts[1] === "revisions" && parts[0] && parts[2]) {
      return { section, id: decodeURIComponent(parts[0]), revision: decodeURIComponent(parts[2]) };
    }
    if (parts.length > 1) return { section: "missing" };
    const id = parts[0] ? decodeURIComponent(parts[0]) : undefined;
    if (section === "sources" && id === "reviews") return { section, id, query };
    if (section === "source-snapshots" && id) return { section: "sources", id, snapshot: true, query };
    if (!Object.hasOwn(sections, section)) return { section: "missing" };
    if (id && ["dashboard", "sources", "trends", "settings"].includes(section)) return { section: "missing" };
    return { section: section as SectionKey, id, query };
  } catch {
    return { section: "missing" };
  }
}

export function Workbench({ session, pending, error, onLogout }: {
  session: Session;
  pending: boolean;
  error: string;
  onLogout: () => void;
}) {
  const [route, setRoute] = useState(location);
  useEffect(() => {
    const handler = () => setRoute(location());
    window.addEventListener("hashchange", handler);
    return () => window.removeEventListener("hashchange", handler);
  }, []);

  const heading = route.section === "missing" ? "页面未找到"
    : route.snapshot ? "来源快照"
    : route.section === "sources" && route.id === "reviews" ? "披露核查快照"
    : route.id && route.section === "vulnerabilities" ? route.id
    : route.id && route.section === "components" ? (route.id === "hotspots" ? "组件热点排行" : "组件详情")
    : route.id && route.section === "public-artifacts" ? "公开材料详情"
    : route.section === "reports" && route.id === "digest-archive" ? "每日精选归档"
    : route.id && route.section === "reports" ? (route.id === "research-digest" ? "研究选题速览" : "日报详情")
    : route.section === "ai-runs" && route.id === "disclosure-queue" ? "披露建议待审队列"
    : route.id && route.section === "ai-runs" ? "分析详情"
    : route.id && route.section === "research-tasks" ? (route.id === "library" ? "研究知识库" : "研究任务详情")
    : sections[route.section];

  let parentHref = route.section !== "missing" && route.china ? "#/vulnerabilities/china" : `#/${route.section}`;
  let parentLabel = route.section === "missing" ? "" : sections[route.section];
  if (route.section === "sources" && route.snapshot) {
    const from = new URLSearchParams(route.query).get("from");
    if (from === "public-artifacts") {
      parentHref = catalogHref(readCatalogLocation(route.query ?? ""));
      parentLabel = sections["public-artifacts"];
    } else if (from === "disclosure-reviews") {
      parentHref = reviewHref(readReviewLocation(route.query ?? ""));
      parentLabel = "披露核查快照";
    }
  }
  return (
    <div className="ciw-console">
      <header className="ciw-header">
        <a className="ciw-brand" href="#/dashboard">
          <span className="ciw-logo" aria-hidden="true">CIW</span> Cyber Intelligence Workbench
        </a>
        <div className="ciw-account">
          <span>已登录 · {session.user.login}</span>
          <button className="ciw-secondary" type="button" onClick={onLogout} disabled={pending}>退出登录</button>
        </div>
      </header>
      <aside className="ciw-sidebar">
        <nav aria-label="情报导航" className="ciw-nav">
          {Object.entries(sections).map(([key, title]) => (
            <a key={key} href={`#/${key}`} aria-current={route.section === key ? "page" : undefined}>{title}</a>
          ))}
        </nav>
      </aside>
      <main className="ciw-content">
        {route.section !== "missing" && route.id && (
          <a href={parentHref} className="ciw-crumb"><span aria-hidden="true">←</span> {parentLabel}</a>
        )}
        <h1>{heading}</h1>
        {error && <p role="alert" className="ciw-empty">{error}</p>}
        {route.section === "dashboard" && <DashboardView />}
        {route.section === "vulnerabilities" && <>
          <EditionLinks china={!!route.china} />
          {route.china ? (route.id ? <ChinaDetail key={route.id} id={route.id} session={session} /> : <ChinaView />)
            : route.id ? <VulnerabilityView key={route.id} id={route.id} /> : <VulnerabilitiesView />}
        </>}
        {route.section === "research-tasks" && (!route.id || route.id === "library") && <nav className="ciw-editions" aria-label="研究记录导航">
          <a href="#/research-tasks" aria-current={!route.id ? "page" : undefined}>核查任务</a>
          <a href="#/research-tasks/library" aria-current={route.id === "library" ? "page" : undefined}>研究知识库</a>
        </nav>}
        {route.section === "research-tasks" && (route.id === "library" ? <ResearchLibrary /> : route.id
          ? <ResearchDetail key={route.id} id={route.id} session={session} /> : <ResearchView key={route.newTaskCve} session={session} newTaskCve={route.newTaskCve} />)}
        {route.section === "reports" && <>
          {(!route.id || route.id === "research-digest" || route.id === "digest-archive") && <nav className="ciw-editions" aria-label="日报与选题">
            <a href="#/reports" aria-current={!route.id ? "page" : undefined}>日报归档</a>
            <a href="#/reports/research-digest" aria-current={route.id === "research-digest" ? "page" : undefined}>研究选题速览</a>
            <a href="#/reports/digest-archive" aria-current={route.id === "digest-archive" ? "page" : undefined}>每日精选归档</a>
          </nav>}
          {route.id === "digest-archive" ? <DigestArchives /> : route.id === "research-digest" ? <ResearchDigestView /> : route.id
          ? <ReportDetail key={`${route.id}:${route.revision ?? ""}`} id={route.id} revisionId={route.revision} session={session} /> : <ReportsView session={session} />}
        </>}
        {route.section === "settings" && <WorkflowSettings session={session} />}
        {route.section === "ai-runs" && (route.id && route.id !== "disclosure-queue"
          ? <AnalysisDetail key={route.id} id={route.id} session={session} />
          : <AnalysisView key={route.id ?? "all"} pendingDisclosure={route.id === "disclosure-queue"} session={session} />)}
        {route.section === "trends" && <Suspense fallback={<Empty>正在读取图表…</Empty>}><TrendsView /></Suspense>}
        {route.section === "components" && <>
          {(!route.id || route.id === "hotspots") && <nav className="ciw-editions" aria-label="组件情报">
            <a href="#/components" aria-current={!route.id ? "page" : undefined}>组件目录</a>
            <a href="#/components/hotspots" aria-current={route.id === "hotspots" ? "page" : undefined}>热点排行</a>
          </nav>}
          {route.id === "hotspots" ? <ComponentHotspots /> : route.id
            ? <ComponentView key={route.id} id={route.id} session={session} /> : <ComponentsView />}
        </>}
        {route.section === "public-artifacts" && (route.id
          ? <ArtifactView key={route.id} id={route.id} />
          : <ArtifactsView query={route.query ?? ""} />)}
        {route.section === "sources" && (route.id === "reviews" && !route.snapshot ? <ReviewSnapshots query={route.query ?? ""} /> : route.id
          ? <SnapshotView key={route.id} id={route.id} session={session} />
          : <SourcesView session={session} />)}
        {route.section === "missing" && <Empty><a className="ciw-text-link" href="#/dashboard">返回工作台</a></Empty>}
      </main>
    </div>
  );
}
