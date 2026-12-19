# Cyber Threat Intelligence & Vulnerability Workbench

AI 驱动的网络安全漏洞情报与自动化研究工作台

CIW 是面向安全研究、渗透测试和漏洞分析人员的本地优先漏洞情报工作台。首批覆盖 Java、PHP 组件，提供 CVE 与公开 PoC / EXP 状态追踪、研究排序、AI 辅助分析、人工验证记录及中文日报。

**CIW v1.0 产品规划已接入现有工作台。** 总览和九个业务模块共用一个本地工作区。总览按浏览器时区显示新增 CVE、当前高危 CVE、首次明确报告 PoC 的公告和待核查任务，可直接打开来源快照或登记补丁核查任务。 漏洞情报分为国际版和中国版。国际版按 CVE 检索，中国版保留 CNVD、CNNVD 原生编号及公告明示的 CVE 映射。两个列表都在 PoC/EXP 列标注披露状态及报告该状态的公告，缺少证据时显示“未知”。

## 本地启动

先确认 `docker info` 能连接 Docker Engine，`docker compose version` 可用，Node.js 版本与 `.nvmrc` 一致。

```bash
cp -n .env.example .env
```

在 `.env` 分别填写 `CIW_DB_PASSWORD` 和 `CIW_DB_OWNER_PASSWORD`。使用两个不同的强口令。首次启动时数据库使用这些口令初始化持久卷。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml up --build --wait
docker compose --env-file .env -f infra/compose/compose.yaml exec api python -m ciw.bootstrap
cd apps/web
npm ci
npm run dev
```

打开 [本地工作台](http://localhost:5173)，使用刚创建的管理员账号登录。健康检查可通过 [就绪端点](http://localhost:8000/health/ready) 查看。改动 API 端口时同步设置 `CIW_API_TARGET` 和 `CIW_WEB_ORIGIN`。Docker 镜像代理与本地故障排查见 [部署设计](docs/DEPLOYMENT.md)。

## 同步公开情报

首次登录后，从「自动化工作流」选择要同步的来源，然后在「漏洞情报」和「组件」查看结果。CVE Program 从最近一次官方增量起步，CISA KEV 同步完整目录，GitHub Advisory Database 首次同步最近 30 天内 Maven、Composer 的已审阅公告。任务达到批次上限时，可点「继续同步」从已保存的游标恢复。

开启自动采集后，分页来源读到 12 页仍有剩余时，调度器约一分钟后从断点继续。总览和自动化工作流显示本次任务已处理的页数、记录数和最近保存时间。「本轮待续采」说明当前窗口仍有剩余，「上次完整同步」显示最近一次读完整个窗口的时间。上游限流时可查看原因和计划重试时间。

新生成的每日精选和自然日日报在文末记录生成时的来源覆盖，包括待续采、限流、失败以及最近一次完整同步时间。手动导入的国内公告列出最近导入时间。历史归档和已保存的日报修订保留当时的正文。

NVD 首次采最近 7 天修改的 CVE，OSV 首次采最近 7 天的 Maven、Packagist 公告。FIRST EPSS 每日为已入库的 CVE 补充带日期的概率和百分位。历史范围与增量窗口见[来源目录](docs/DATA_SOURCE_CATALOG.md)。

历史补采从启用当月开始，按 **NVD 首次发布日期（UTC）** 逐月回溯到 1988 年 1 月。首月覆盖月初至首次启动时刻，之后发布或修订的公告由增量同步接续。后台核查每条 CVE 的公告引用，整月去重数与 NVD 返回的总数一致后再进入上个月。在「自动化工作流 → 按月补采 NVD 公告」可刷新进度，分别查看每月提及 PoC、EXP 和类型未明材料的 CVE 数。同一 CVE 可计入多列，详情页保留报告该信息的公告。关闭自动采集后保留断点，重新开启可续采。

在「系统设置」开启“按来源周期自动采集”和“每天生成前一日的草稿”。首次部署时，采集开关继承 `CIW_INTEL_AUTO_SYNC`，在界面保存后的选择优先。调度器和 Worker 随 Compose 运行。配置模型后，管理员可启用自动研判，系统每 5 分钟检查最近 24 小时内修订的 P1/P2 记录，每轮最多提交 4 条，与人工分析共用每日 30 次预算。结果在 AI 分析中心审核。

在「组件情报中心 → 热点排行」切换 7 天 / 30 天，查看关联组件、CVE 数与高危数。从总览的优先核查队列打开任务，记录补丁、资产或配置证据。离线容器支持核对 CycloneDX 清单内的确切组件版本。日报自动引用入选修订的已采纳 AI 摘要和当日验证记录。[离线实验室](docs/LAB.md)

### 中国公告与分析

在项目根目录执行以下命令，导入两条已核实的 CNVD 公告。重复执行会复用快照。CNNVD 支持经复核的本地文件导入，初始数据为空。来源覆盖、原文链接和文件格式见[中国情报来源](docs/CHINA_SOURCES.md)。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml exec -T api python -m ciw.china_import --curated
```

打开[国际版](http://localhost:5173/#/vulnerabilities)或[中国版](http://localhost:5173/#/vulnerabilities/china)。从研究记录登记 CVE 对应的补丁、配置或资产核查结果，在趋势分析中查看本地首次观察和更新的 CVE。AI 分析中心支持 CVE 修订研判、公开材料修订的脱敏静态审阅与人工审核。从来源快照选择一条符合条件的公告摘录，可提交披露建议。分析员在[披露建议待审队列](http://localhost:5173/#/ai-runs/disclosure-queue)核对引文，采纳后两个目录标注“人工确认”并保留审核记录。模型默认关闭，配置方式见[部署设计](docs/DEPLOYMENT.md)。 本机真实模型的五条公告实测、原文和复核命令见[披露建议评估](docs/DISCLOSURE_EVALUATION.md)。

## 分页、日报与通知

在 PoC / EXP 中心，「已公开 PoC」按漏洞归并来源，展开可核对公告依据，包括 CISA 在 SSVC 评估时明确记载的公开 PoC。「公告提及」可按 CVE、公告编号及 PoC、EXP、类型未注明筛选当前国际公告的引用声明，查看引用平台和来源快照。[已公开 PoC](http://localhost:5173/#/public-artifacts) · [公告提及](http://localhost:5173/#/public-artifacts?view=mentions)

两个漏洞目录的页脚显示筛选后总数、当前页与总页数，可选择每页 10、25、50 或 100 条。打开漏洞详情可以核对披露声明、来源公告及所属快照。CVE Program、NVD、GitHub Advisory、OSV、CNVD、CNNVD 的公告新快照在入库时核查，来源页显示已核查 / 已保存快照数。旧库可使用本地 CLI 补录核查标记。见[PoC/EXP 维护说明](docs/DISCLOSURE_COLLECTION.md)。

在「自动化工作流 → 本地披露核查覆盖」点击某来源的待核查数量，可查看需要首次核查或按新版规则复核的公告。点击总快照数可浏览该来源的所有版本。列表可切换为「有披露声明」或「未见披露声明」。从公告详情返回后保留原筛选、页码和每页条数。[查看待核查公告](http://localhost:5173/#/sources/reviews?status=pending)

在[每日情报日报](http://localhost:5173/#/reports)选择日期和时区，生成中文草稿。校阅后可保存新版本并发布。[系统设置](http://localhost:5173/#/settings)可设置生成上一自然日日报的时间，日程与 Telegram 通知初始关闭。接入可选通知服务见[n8n 配置](docs/NOTIFICATIONS.md)。

## 每日选题与研究知识库

打开[研究选题速览](http://localhost:5173/#/reports/research-digest)。默认查看最近 48 小时内本地已观察且上游确有更新的公告，可切换 72 小时，或取消上游时间筛选查看本地补录。勾选“仅看窗口内首次披露”可按来源公布的披露日期选题。旧漏洞的近期修订仍能在默认视图查看。按漏洞聚合时保留国内公告原生编号和明示映射。每条分列 PoC、EXP、类型未注明的来源声明，可核对公告、快照、公开或撤回状态。NVD 的 Exploit 标签只支持“来源提及、类型未注明”。可在页面内预览当前条件下排名前 15 条的精选，也可下载 Markdown。

PoC / EXP 中心每行对应一个漏洞。可按漏洞编号、公告原生编号或公告标题搜索，展开后逐份核对公告原文、快照、PoC 和 EXP 状态。公开来源数按当前明确公开 PoC 的公告计数。进入快照后从页面返回或使用浏览器后退，都会保留搜索、页码、每页条数和展开项。国际版与中国版详情仅在当前证据明确记录 PoC 已公开时提供单漏洞研究报告。同一漏洞的一份公告撤回时，其他当前公告或已采纳的人工审核仍可支持报告。详情逐条列出状态、出处与快照。最后一份依据撤回后，原位置显示原因和来源。中国公告只按明示的 CVE 汇总依据，也可凭原生编号独立出报告。研究报告和资产清单规则均可在线预览或下载，国际版支持选择对应修订的 JSON 规则，用离线核查器匹配自有资产清单。带漏洞编号的结果导入时会校验当前任务的 CVE。[清单核查说明](docs/LAB.md)

打开研究报告预览可核对漏洞编号、生成时间和依据快照。点击“下载此版本”后，系统重新核对依据，通过后保存预览中的 Markdown。若依据已变，可在原窗口重新预览。若资格失效，可打开快照核对当时的公告。资产清单规则预览显示修订号，日报详情显示当前选定的草稿、发布版或历史版本，两者都可下载当前展示的版本。

CVE 核查任务和已登记观察的中国公告都能在研究知识库找到。支持按漏洞编号、公告标题或任务标题检索。从中国公告详情可直接登记补丁、配置或资产核查，记录绑定当时的快照。CVE 档案另提供最近任务及资产清单规则。[研究知识库](http://localhost:5173/#/research-tasks/library)

启用日报日程后，调度器在工作区每日设定时间到达后，将当日 48 小时选题精选写入 Compose 的 `digest_archive` 私有卷。文件名按工作区日期，同日首次成功写入后保留。进入「每日情报日报 → 每日精选归档」，选择日期并点击「查询」即可预览或下载当时保存的 Markdown。自然日日报草稿继续使用数据库版本历史。[每日精选归档](http://localhost:5173/#/reports/digest-archive)

也可将归档文件复制到当前目录：

```sh
docker compose --env-file .env -f infra/compose/compose.yaml cp scheduler:/home/ciw/security-digest/YYYY-MM-DD.md .
```

## 验证

```bash
# 项目根目录
cd apps/api
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-test.txt
python -m pytest -q

# 项目根目录另开终端
cd apps/web
npm ci
npm run build
npm test
npx playwright install --with-deps chromium
npm run test:e2e
```

Playwright 使用运行中的后端与专用测试账号，运行前通过 `CIW_E2E_LOGIN`、`CIW_E2E_PASSWORD` 提供该账号。若要启用 Pytest 的实际任务集成测试，同时设置 `CIW_IT_URL=http://localhost:8000` 并使用测试管理员。

## 环境与技术栈

| 层 | 技术 |
| --- | --- |
| 前端 | React、TypeScript、Vite、Tailwind CSS、shadcn/ui、ECharts |
| 后端 | Python、FastAPI、Pydantic、SQLAlchemy 2、Alembic |
| 数据与任务 | PostgreSQL、Redis、Celery |
| 模型与集成 | 可配置模型 API、模块化 Agent、n8n、Telegram |
| 开发和部署 | Ubuntu 24.04 WSL、本地 Docker Compose、后续 VPS Docker Compose |
| 测试 | Pytest、Vitest、Playwright |

## 项目文档

- [协作约定](AGENTS.md)、[目标](GOALS.md)、[阶段计划](PLANS.md)、[提示词规范](PROMPTS.md)
- [产品需求](docs/PRD.md)、[系统架构](docs/SYSTEM_ARCHITECTURE.md)、[数据库设计](docs/DATABASE_DESIGN.md)、[API 设计](docs/API_DESIGN.md)
- [安全设计](docs/SECURITY_DESIGN.md)、[数据源目录](docs/DATA_SOURCE_CATALOG.md)、[AI Agent 设计](docs/AI_AGENT_DESIGN.md)、[部署设计](docs/DEPLOYMENT.md)

### GitHub 版本控制

项目远程为 [Kris-smile/Cyber-Intelligence-Workbench](https://github.com/Kris-smile/Cyber-Intelligence-Workbench)。本机的远程地址保存在仓库的 Git 配置中。推送使用本机 Git 凭据管理器的 HTTPS 认证或已授权的 SSH 密钥。应用运行配置与 GitHub 身份验证独立。
