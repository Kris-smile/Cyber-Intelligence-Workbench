# API 设计

同源 JSON API 使用 `/api/v1`，由 FastAPI 与 Pydantic 生成 OpenAPI。下表路径均相对于此版本前缀。系统探针单独使用 `/health/live` 和 `/health/ready`，仅返回最小状态。时间使用 UTC RFC 3339，日期参数使用 YYYY-MM-DD，时区使用 IANA 名称。

## 路由

| 模块 | 路径 | 权限和结果 |
| --- | --- | --- |
| 会话 | POST `/session`、GET `/session`、DELETE `/session` | 登录限流，登录成功返回当前用户且设置会话 Cookie。获取或退出需要会话。 |
| 研究选题速览 | GET `/research-digest?hours=48&page=1&page_size=15`、GET `/research-digest.md?hours=48` | 工作区会话及查询限流。支持 48 或 72 小时，JSON 每页 1–50 条，Markdown 列出前 15 条。依据当前来源快照的本地观察或审核时间筛选，另列上游修订时间。按 CVE 或国内原生公告编号去重，附声明变化、PoC/EXP 证据和影响范围。 |
| 研究知识库 | GET `/research-library?q=&page=1` | 工作区会话。汇总已有任务的 CVE 和已有人工观察的中国公告，可按原生编号、漏洞标题或任务标题检索；每页 25 条，按最近研究活动排序。保留任务数量、有效观察数、最近任务与最近观察。被更正的观察从有效计数中剔除。 |
| 单漏洞报告 | GET `/vulnerabilities/{cve_id}/research-report.md`、GET `/china/advisories/{native_id}/research-report.md` | 工作区会话及查询限流。仅在当前证据明确记载 PoC 已公开时生成私有 UTF-8 Markdown，同一正文用于页面预览和下载。两版漏洞详情及知识库条目用 `research_report_available` 标识是否提供报告。缺少合格证据时，报告接口返回 404 `research_report_unavailable`，详情仍提供来源。国际版含版本声明、来源分歧、披露证据、只读规则覆盖与人工观察；中国版收录公告修订，并在明示映射有效时附关联 CVE 档案。 |
| 报告预览与版本复核 | 在任一上述 Markdown 地址使用 GET `?preview=true` 或 GET `?verify_basis=<basis>` | 预览返回 JSON，含 `identifier`、`generated_at`、`snapshots`（快照 ID、来源和公告编号）、`basis`、`filename` 和原始 Markdown `body`。复核先在同一只读一致性视图内检查当前资格，再比对本次导出的正文、依据快照及已采纳审核 ID。生成时间独立于版本。相符返回 204 空响应，依据更新返回 412 `research_report_changed`，资格失效返回 404 `research_report_unavailable`。预览和复核各自读取当时的数据。客户端仅在收到 204 后保存本次预览正文。 |
| 报告依据 | GET `/vulnerabilities/{cve_id}`、GET `/china/advisories/{native_id}` | 国际详情提供 `disclosure_evidence` 和 `disclosure_check`。中国详情的 `report_evidence` 和 `report_check` 按公告明示的 CVE 汇总，未映射时限于本公告。两版的报告核查范围在存在适用快照时附 `snapshot_id`。报告不可用且当前有公开 PoC 建议待人工审核时，`pending_report_review` 提供最近一条建议的 `run_id` 和 `snapshot_id`，其他情况为 null。 |
| 仪表盘 | GET `/dashboard` | 汇总日窗与来源状态。参数 `date`、`timezone` 可选。 |
| CVE | GET `/vulnerabilities`、GET `/vulnerabilities/{cve_id}`、GET `/vulnerabilities/{cve_id}/revisions` | 列表支持 `q`、`severity`、`component_id`、`updated_since`。详情包含范围、材料关联及来源声明摘要。 |
| 中国版 | GET `/china/advisories`、GET `/china/advisories/{native_id}` | 检索原生编号、标题或明示的 CVE，可用 `source=cnvd` 或 `cnnvd` 筛选。详情附最近 25 条来源快照。 |
| 中国公告核查 | GET、POST `/china/advisories/{native_id}/observations` | 读取同一公告最近 50 条观察及总数。写入需具备工作区会话、CSRF、幂等键，并提交当前快照标识、方法、结论、观察时间、环境及证据。快照变化返回 409，成功的请求支持原样重试。记录和审计事件在同一事务提交。 |
| 公开 PoC 来源目录 | GET `/public-artifacts/catalog?q=&page=1&limit=25` | 登录后可检索漏洞编号、来源公告编号或标题。按当前来源快照与关联漏洞列出公开 PoC 证据，附来源、核查时间、其他材料状态与分页总数。 |
| 按漏洞查看公开 PoC 来源 | GET `/public-artifacts/catalog/vulnerabilities?q=&page=1&limit=25` | 登录和查询限流同快照目录。按漏洞返回 `identifier`、标题、明示映射、详情入口编号、`public_source_count` 和 `checked_at`。总数按漏洞计，公开公告按当前快照去重。最近核查取各当前来源的本地核查或已采纳审核的最近时间，未知为 null。可按任一当前来源的编号或标题搜索。 |
| 漏洞的全部当前公告 | GET `/public-artifacts/catalog/vulnerabilities/{identifier}/sources` | 返回该漏洞当前适用的公告快照、各自标题、公告链接、披露观察、核查与采集时间。某份公告已撤回、尚无披露声明或待核查时仍可查阅。整项已无公开 PoC 依据或编号不存在时返回 404 `public_poc_not_found`。列表与展开分两次读取，每次使用一致的数据库快照。 |
| 公开材料 | GET `/public-artifacts`、GET `/public-artifacts/{id}`、GET `/public-artifacts/{id}/revisions` | 材料历史列表支持 `cve_id`、`disclosure_status` 和游标。详情附关联声明及修订。 |
| 组件 | GET `/components`、GET `/components/{id}`、POST `/components`、POST `/components/{id}/aliases`、PUT `/components/{id}/watch` | 按生态、名称检索。管理员创建组件和映射。分析员可更新共享关注状态，操作写审计。 |
| 来源 | GET `/sources`、GET `/source-snapshots/{id}`、POST `/sources/{key}/sync`、POST `/public-artifacts/observations` | 看覆盖、更新时间及快照元数据和受控摘录。管理员手动同步，返回 202。分析员提交人工披露状态观察，保存到 analyst_metadata 来源。 |
| 本地披露核查 | GET `/disclosure-reviews/coverage` | 已登录工作区成员可读，使用昂贵查询限额。按适用来源返回本地快照核查覆盖。 |
| 核查快照列表 | GET `/disclosure-reviews/snapshots` | 同一读取权限与限额。按来源、核查状态分页，返回公告编号、快照 ID、当前或历史版本、采集和核查时间。 |
| 模型分析 | GET `/model-profiles`、POST `/ai-runs`、GET `/ai-runs`、GET `/ai-runs/{id}`、POST `/ai-runs/{id}/reviews` | 模型配置读接口返回可用标识和版本。提交目标修订及证据，返回 202。查看运行与审阅历史，追加审阅结论。 |
| 研究记录 | GET、POST `/research-tasks`，GET、PATCH `/research-tasks/{id}`，GET、POST `/research-tasks/{id}/results` | 更新任务要求锁版本。添加更正结果时提供 `supersedes_id`。 |
| 趋势 | GET `/trends` | 输入 `from`、`to`、`timezone`、`bucket`、`metric`，可选 `ecosystem`、`component_id`、`severity`。指标为 `new_cves` 或 `updated_cves`。 |
| 日报 | GET `/reports`、GET `/reports/{id}`、GET `/reports/{id}/revisions`、POST `/reports/generate`、POST `/reports/{id}/revisions`、POST `/reports/{id}/publish` | 生成请求包含日报日期与时区，返回 202。已存在日报的时区固定，冲突生成任务以类型化错误结束。读取详情时可带 `revision_id` 获取该日报的指定历史版本和证据。编辑草稿可引用已接受的相关 AI 运行。发布要求提供选定版本及 `If-Match`，原子写入通知任务。 |
| 设置和通知 | GET、PATCH `/settings`，GET `/notifications`，POST `/notifications/{id}/retry` | 设置可由工作区成员读取。修改设置与查询、处理通知需管理员，重试命令返回 202。设置更新要求锁版本。人工重试必须记录已确认未发送的依据，沿用事件键并递增投递代数。 |
| 通知回调 | POST `/integrations/n8n/delivery-status` | 专用 HMAC 身份。按事件键、投递代数和状态幂等确认，接受重复回调。 |
| 任务 | GET `/jobs/{id}` | 管理员、发起人或具备关联对象访问权限的分析员可查看。返回状态、次数、可公开的错误码和结果引用。 |

除登录、系统探针和签名集成入口外，默认会话必需。分析员可以查看共享工作区业务数据。工作区日程与通知开关随设置生效。来源注册和模型端点由受控部署配置加载，密钥存储见 [部署设计](DEPLOYMENT.md)。

Phase 4 增加日报生成、编辑、发布、日程配置和通知接口。Phase 3 已开放中国公告查询、模型运行及审核、研究记录和趋势统计。国际列表、详情及中国列表、详情均返回 `disclosure_evidence[]`，每项包括 `kind`、`status`、`source_key`、`source_url` 和 `snapshot_id`；没有可用声明时返回空数组。此前已开放系统探针、会话、任务、仪表盘、CVE、公开材料和来源读取，组件读取与关注，以及管理员来源同步。快照端点返回来源地址、存储片段与上游记录的摘要及时间。首次同步范围和扫描进度由 `/sources` 的 `coverage` 和 `latest_job` 返回。单任务最多处理 12 批，`result_ref.complete=false` 时可发起新任务继续。管理员仍可通过 `POST /jobs/synthetic` 验证合成任务。其余路由按阶段实现。

## 总览指标与修复核查队列

`GET /dashboard` 在一次可重复读事务中返回 `data.metrics`、`data.remediation_queue`、实际的来源状态及最近漏洞。既有的顶层统计字段保留原格式。会话和昂贵查询限流沿用漏洞目录的约定。

| metrics 字段 | 统计范围与空值 |
| --- | --- |
| `new_cves` | 国际目录中按本地首次入库时间落入所选自然日的 CVE 数。没有入库 CVE 且发现来源从未同步成功时返回 null。 |
| `high_risk_cves` | 当前国际目录中有有效 CVSS、评分无来源分歧的 high 或 critical 漏洞数，排除已拒绝 CVE。首次采集前或已有记录却缺少可用评分时返回 null。 |
| `new_poc_disclosures` | 按本地采集时间，计算首次出现明确 PoC「已报告」或「已公开」来源声明的公告数。同一公告的后续修订、同一快照的多条声明均只计一次。包含中国公告和国际来源的显式声明。未知类型的 EXP 引用标签和人工审核判断在详情中独立展示。尚无适用来源采集或核查记录时返回 null。 |
| `open_research_tasks` | 当前工作区处于 open 或 in_review 的人工验证任务数。已关闭任务从计数中移除，空工作区为 0。 |

自然日由 `date`、`timezone` 决定，响应提供含起始、不含截止的 UTC 边界。日内计数反映本地观测，源站历史覆盖见来源页。严重性和任务数在查看时计算。

`new_poc_evidence[]` 返回该日最多八条首次披露快照，按首次本地观测时间倒序，每份公告只出现一次。每条附 `source_key`、`external_key` 和 `snapshot_id`，可通过快照详情核对来源。日内总数独立于八条的显示上限。

`remediation_queue` 复用漏洞目录的 P1/P2 规则。优先级相同时按当前修订时间倒序、CVE 编号升序，最多返回八个 CVE。每项含 `cve_id`、`title`、`priority`、`watched_match`、`kev_status`、`cvss_score`、`score_conflicted`、`effective_at` 和 `open_task_id`。关注匹配要求启用关注且有可解析、已确认的受影响范围。CVSS 有分歧时详情保留各方声明。若已有核查任务，`open_task_id` 指向最近更新的 open 或 in_review 任务，否则为 null。读取队列不会创建任务。

## 协议和失败处理

- 成功的单资源响应含 `data`。列表含 `data`、`next_cursor`，游标为不透明令牌，绑定筛选和排序，使用稳定排序键与 ID。默认 25、上限 100。异步提交返回 `202` 和 `data.job_id`，附 `Location` 指向任务状态。趋势按半开窗口查询，起始日包含，截止日排除，最多 366 天。bucket 为 day 或 week。
- 异步命令、发布、人工披露观察、追加审核与研究结果要求 `Idempotency-Key`。异步命令以操作类型、用户及资源作用域写入 `jobs.dedupe_key`，保存请求摘要。同步命令通过 `audit_events` 的专用幂等字段和唯一约束在业务事务内保存请求摘要及响应资源标识。相同键与摘要返回原结果，摘要不同返回 409。
- 并发修改常规设置和研究任务使用版本 ETag 与 `If-Match`，过期返回 412，缺少前置条件返回 428。日报的当前草稿新增与发布也适用版本 ETag。
- 错误信封含 `error.code`、`error.message`、`error.request_id`，字段校验可附脱敏后的 `error.details`。统一处理 400 业务输入错误、401 未认证、403 未授权、404 未找到、409 状态或幂等冲突、412 版本冲突、413 过大、422 校验失败、428 缺少前置条件、429 限流、500 未预期错误、503 依赖不可用。
- 各业务路由适用默认用户与 IP 维度安全限流，登录、昂贵查询、异步操作及集成入口另有独立限额。限额、Redis 失败和代理边界见 [安全设计](SECURITY_DESIGN.md)。每个请求分配请求 ID 供链路追踪。

## 本地披露核查

两版 `disclosure_evidence[]` 的每一项另含 `evidence_location`、`fetched_at`、`upstream_updated_at`、`checked_at`、`parser_version`。采集时间、上游时间和本地核查时间分别取自该条证据的快照。升级后尚未回填的证据仍可读取，本地核查时间和规则版本为空。公告章节位置使用 `cna_references`、`bulletin_summary`、`bulletin_body`。旧记录只定位到 `snapshot_field` 或 `imported_observation`，无法识别的位置返回 null。

中国公告的 `upstream_updated_at` 延用导入时的版本排序时间。若来源仅有发布日期，导入器以该日期的 UTC 零点表示。页面按“来源版本时间”展示。

`/source-snapshots/{id}` 的 `disclosure_review` 包含字符串型 `parser_version`、`checked_at` 和该快照的 `observations[]`，每项包括类型、状态、位置，以及有依据时的引用平台 `reference_platforms`。空数组表示已检查且该快照没有披露声明，null 表示尚无核查记录。支持来源为 CVE Program、NVD、GitHub Advisory、OSV、CNVD、CNNVD。漏洞列表与详情的 `disclosure_check` 提供适用公告数、已核查数、已检查引用栏目数；中国版按该公告快照统计。中国公告的历史只展示当次快照的原生证据。

`/disclosure-reviews/coverage` 的 `data[]` 按来源返回，`total_snapshots` 包括已保存的历史快照。`reviewed_snapshots` 是达到当前核查规则版本的快照数，等于 `with_evidence` 和 `without_evidence` 之和。`pending_snapshots` 包括从未核查和规则版本落后的快照。各行带有 `source_key`、`parser_version` 和最近一次达到该版本的 `last_reviewed_at`。空来源的计数均为零，时间为 null。

`/disclosure-reviews/snapshots` 支持可选的 `source`、`status`（默认 `pending`，另支持 `with_evidence`、`without_evidence`、`all`）、`page` 和 `limit`。列表沿用覆盖页的统计范围，按采集时间降序排列，以快照 ID 稳定排序。响应含 `data[]` 和 `pagination`。旧版核查保留 `review_version` 与 `checked_at`，待核查项的 `evidence_count` 为 null。快照详情的 `disclosure_review.requires_recheck` 指明上次核查是否使用旧版规则。

## 公告摘录与人工审核

`GET /source-snapshots/{id}` 另返回 `disclosure_excerpts[]` 和 `analyst_observations[]`。每条可选摘录含 `id`、`field`、`value`、`locator`、`source_key`、`snapshot_id`。提交 `POST /ai-runs` 时指定 `agent_key=disclosure_suggestion`、`model_profile_key=workspace`、`snapshot_id`、`excerpt_id`、`excerpt_consent=true`，并提供幂等键。模型停用、摘录不可用返回 409，缺少同意或指定多个目标返回 422。

`GET /ai-runs?agent_key=disclosure_suggestion&review_status=pending` 返回已完成且等待人工审核的建议。模型拒答或引文不匹配可返回未知分类，此类结果允许拒绝或标记需修改，采纳返回 409。传输失败的任务及错误码可从全部分析记录查看。

`POST /ai-runs/{id}/reviews` 追加审核决定。已采纳的明确建议在两个目录的 `disclosure_evidence[]` 中携带 `attribution=analyst_review`、`run_id`、`review_id`、`reviewed_by` 与人工审核时间 `checked_at`。同一运行最近一次决定生效。当前目录只采纳当前来源快照的判断，中国公告历史只包含该次快照自身证据。来源规则核查仍在 `disclosure_review` 单独显示。

## 采集任务进度

已登录成员可用 `GET /api/v1/public-artifacts/mentions` 分页读取 CVE Program、NVD、GitHub Advisory 和 OSV 当前有效快照中状态为 `reported` 的引用声明。`q` 匹配 CVE 或来源公告编号，`kind` 可选 `poc`、`exp`、`unknown`，`page` 与 `limit` 使用编号分页。总数单位为声明，每行含漏洞编号、报告公告、来源快照、核查时间和带类型、状态与平台的 `observation`。已公开 PoC 的分组目录按漏洞计数，CISA 评估证据的位置为 `cisa_ssvc`。

已登录成员可用 `GET /api/v1/sources/nvd/history` 读取已开始的首次发布月份。`data` 按月倒序，空数组表示尚未启动。每行含 `month`（UTC 月初）、`window_end`（含）、`next_index`、`total`（首批返回前为 null）、`completed_at`、`last_error`、`next_attempt_at` 和 `auto_sync_enabled`（工作区与 NVD 两个开关的有效值）。`checked` 为本轮已核查的唯一 CVE 数，`poc`、`exp` 和 `untyped` 按同一批公告引用中的提及计数，可重叠。完整空月的 `total` 为零且带完成时间。

`/sources` 和 `/dashboard` 的来源对象含有效的 `auto_sync_enabled`。关闭自动采集时 `next_due_at` 为空。最近任务和 `/jobs/{id}` 提供 `finished_at` 与 `run_after`，处于 `retry_wait` 的任务按后者重试。`result_ref` 的页数和记录数按任务累计，含同一任务重试前已提交的页。每页与采集断点、`saved_at` 同事务保存，来源的 `last_success_at` 仅在完整窗口完成时更新。历史任务可能缺少 `saved_at`，被拒收的早期目录用 `stale=true` 标识。上游要求延迟重试时，后台调度也会推迟该来源的下一次自动入队。

## 漏洞目录的编号分页

`GET /vulnerabilities` 和 `GET /china/advisories` 支持 `page`（从 1 开始）和 `limit`（默认 25，范围 1–100）。指定 `page` 时返回 `data` 和 `pagination`。例如，筛选后共有 26 条且每页 25 条时，第二页的元数据为 `{"page":2,"page_size":25,"total":26,"total_pages":2}`，`data` 含最后一条。页码超出末页时返回末页。空结果返回空数组，`page=1`、`total=0`、`total_pages=0`。`page` 与 `cursor` 同时出现返回 400。

每次请求使用同一 PostgreSQL 可重复读快照统计匹配记录、读取当前页及披露来源，按目录原生编号倒序。后续翻页请求可见最新提交的数据和总数。未传 `page` 的调用沿用 `next_cursor` 协议。工作台两个漏洞目录可切换每页 10、25、50、100 条，提交筛选或更改每页条数均回到第一页。

## 组件热点与持续工作流

已登录成员可用 `GET /api/v1/research-digest/archives` 读取保存的精选日期，日期按降序排列，支持 `date=YYYY-MM-DD`、`page` 和 `limit`。每项为工作区的归档日期，响应含 `data` 和 `pagination`。`GET /api/v1/research-digest/archives/{day}.md` 返回该文件的原始字节。日期没有归档时返回 404，归档目录不可读取时返回 503。调度器按日写入，API 以只读方式挂载同一私有卷。

`GET /api/v1/component-hotspots?days=7` 支持 7 或 30 个滚动日，按当前版本修订的本地观察时间筛选。每个组件对明确关联的 CVE 去重，返回最多 20 项，附带高危数、关注状态和 UTC 窗口。

`PATCH /api/v1/settings` 接受 `intel_auto_sync`、`auto_triage_enabled`。沿用管理员会话、CSRF、If-Match 及工作区审计。读取时 `auto_triage_ready` 表示已配置模型。管理员启用后，调度器按当前修订去重并复用分析任务的预算、证据快照、失败处理及审核流程。每日草稿的 `input_manifest.reviewed_analyses` 与 `verifications` 保留生成时选定的审核和结果 ID。

研究速览的 `recent_only=true` 要求本地入库与上游日期均在窗口内，用于页面初始视图和每日精选归档。JSON 端点默认保留全部本地观察，下载端点默认开启双时间筛选。窗口使用 UTC 半开区间；上游日期未知时，只会出现在全部本地观察视图中。JSON 和 Markdown 还支持 `published_only=true` 按有依据的公告披露日期筛选，再计算排名、总数与分页。默认包含旧漏洞的近期变更。Markdown 统计仅覆盖选取的至多 15 条，并分别列出窗口总量与入选数量。`GET /api/v1/vulnerabilities/{cve_id}/inventory-rule?revision=N` 下载绑定至第 N 次修订的只读清单规则；省略修订号时选择当前修订。规则包含适用范围、来源键、快照标识及证据位置，对有分歧或缺少解析的范围标注未覆盖数。
