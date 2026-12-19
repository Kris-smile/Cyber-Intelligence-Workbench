# 数据库设计

## 核心实体关系

```mermaid
erDiagram
    data_sources ||--o{ source_records : owns
    nvd_history_months ||--o{ nvd_history_entries : counts
    source_records ||--o{ source_snapshots : versions
    source_snapshots ||--o{ intelligence_claims : supports
    vulnerabilities ||--o{ vulnerability_revisions : versions
    vulnerabilities ||--o{ affected_ranges : affects
    components ||--o{ affected_ranges : has
    components ||--o| component_watches : watched
    vulnerabilities ||--o{ vulnerability_artifacts : references
    public_artifacts ||--o{ vulnerability_artifacts : linked
    vulnerabilities ||--o{ research_tasks : tracks
    research_tasks ||--o{ research_results : records
    china_advisory_snapshots ||--o{ china_observations : documents
    users ||--o{ china_observations : records
    jobs ||--o| ai_runs : executes
    ai_runs ||--o{ ai_reviews : reviewed
    reports ||--o{ report_revisions : versions
    report_revisions ||--o{ report_items : includes
```


PostgreSQL 为系统记录源，Alembic 管理迁移。以下为逻辑设计。表默认 UUID 主键 `id`，时间用 `timestamptz`，审计时间由服务端生成。业务表默认含 `created_at`，可变表含 `updated_at`。字段标注 `?` 时可空。U 表示唯一约束，I 表示二级索引，FK 表示外键。外键默认限制删除并建立查询所需索引，历史节点采用归档或显式状态。所有记载区间采用左闭右开窗口，原始组件版本边界按来源语义另行保存。

## 来源、情报及组件

| 表 | 字段与关联 | 唯一约束与索引 |
| --- | --- | --- |
| `data_sources` | `key, kind, base_url, enabled, cadence_seconds, next_due_at?, cursor? jsonb, coverage jsonb, cursor_version, last_success_at?, policy_version` | U(key)，I(enabled,next_due_at) |
| `nvd_history_months` | NVD 首次发布月、对上游查询的最后一毫秒（含）、当前轮次、下页偏移、上游总数、错误与重试时间、完成时间 | PK(month) |
| `nvd_history_entries` | 各 CVE 在该月最近一轮核查中的轮次号和 PoC、EXP、类型未明三个提及标记。与公告快照和分页断点同事务写入。对账重扫只统计当前轮次。 | PK(month,cve_id)，month 引用月份表 |
| `source_records` | `source_id FK, external_key, canonical_url, first_seen_at, last_seen_at`。一条记录可有多次快照 | U(source_id,external_key)，I(last_seen_at) |
| `source_snapshots` | `record_id FK, upstream_version_key, sha256, media_type, byte_size, compressed_body?, purged_at?, upstream_updated_at?, fetched_at, response_meta jsonb`。保留授权摄取的原始响应片段 | U(record_id,upstream_version_key,sha256)，I(record_id,fetched_at DESC) |
| `disclosure_snapshot_reviews` | 迁移 0008。每个已核查快照一行。`snapshot_id` 引用 `source_snapshots.id`，`review_version` 为正整数，`reviewed_at` 为数据库核查时间，`evidence_count` 为非负整数 | PK(snapshot_id)，用同一主键查找缺失的核查记录 |
| `vulnerabilities` | `cve_id, first_seen_at, last_seen_at, current_revision_id? FK`。CVE ID 大写并校验格式 | U(cve_id)，I(first_seen_at,id) |
| `public_artifacts` | `identity_key, canonical_url?, kind, first_seen_at, last_seen_at, current_revision_id? FK`。kind 为 PoC、EXP 或 unknown | U(identity_key)，I(last_seen_at,id) |
| `vulnerability_artifacts` | `vulnerability_id FK, artifact_id FK, status, current_claim_id? FK`。关联状态为 asserted、disputed 或 retracted | U(vulnerability_id,artifact_id)，I(artifact_id,status) |
| `components` | `ecosystem, namespace, name, purl?, status`。namespace 无值时用空字符串 | U(ecosystem,namespace,name)，PURL 非空时 U(purl) |
| `component_aliases` | `component_id FK, ecosystem, alias_kind, normalized_value, status, evidence_snapshot_id? FK, approved_by? FK users`。同一别名允许多个候选 | U(component_id,alias_kind,normalized_value)，I(ecosystem,alias_kind,normalized_value,status) |
| `affected_ranges` | `vulnerability_id FK, component_id FK, range_key, raw_range, normalized_range? jsonb, scheme, parse_status, status, current_claim_id? FK`。range_key 是版本化规范表达式摘要，解析困难时以原始表达式建立独立待处理条目 | U(vulnerability_id,component_id,range_key)，I(component_id,status,vulnerability_id) |
| `intelligence_claims` | `snapshot_id FK, parser_version, claim_key, field, value jsonb, evidence_locator, action, upstream_effective_at?, vulnerability_id? FK, artifact_id? FK, vulnerability_artifact_id? FK, affected_range_id? FK` | U(snapshot_id,parser_version,claim_key)，对各非空目标建立 I(目标ID,field,upstream_effective_at DESC) |
| `vulnerability_revisions` | `vulnerability_id FK, revision_no, content_hash, effective_at, title?, description?, severity?, cvss_score?, cvss_version?, cvss_vector?, lifecycle_status, kev_status, published_at?, projection jsonb` | U(vulnerability_id,revision_no)，I(effective_at,vulnerability_id)，I(severity,effective_at)。按查询需要为标题和文本建立全文 GIN 索引 |
| `artifact_revisions` | `artifact_id FK, revision_no, content_hash, effective_at, disclosure_status, visibility, projection jsonb` | U(artifact_id,revision_no)，I(effective_at,artifact_id) |
| `component_watches` | `component_id FK, enabled, changed_by FK users` | U(component_id)，I(enabled,component_id) |

每条声明通过 CHECK 约束恰好关联一个目标。关联和受影响区间的当前声明通过复合外键确保归属一致。CVE 和公开材料当前修订也使用复合外键确保归属一致。修订、声明和快照追加保存。声明动作包括 `assert`、`correct`、`retract`。修订 `projection` 保存字段到声明 ID 的映射、冲突和相关范围及材料关联状态。关联或范围的状态影响 CVE 投影时，同一事务创建 CVE 修订。哈希与当前修订比较，状态恢复可产生内容相同的后续修订。

来源声明通过记录键和上游版本或时序比较。缺少上游时序时使用适配器定义的可靠分页水位或首次观察时点，并显示时序不确定性。快照版本键使用上游版本或更新时间。上游缺少版本时，按记录加锁并分配单调观察序号，连续相同摘要沿用当前版本键并更新记录观察时间。上游明确回退至旧内容时保存新的版本键和快照。跨来源字段选择遵循 [来源目录](DATA_SOURCE_CATALOG.md)。缺项与撤回按来源协议判定。CVE 维护 `published`、`reserved`、`rejected` 或 `unknown`，KEV 状态为 `listed`、`absent` 或 `unknown`。`absent` 要求有成功导入的完整 KEV 目录。

Phase 2 使用来源和公告键派生的披露状态标识。历史快照保存防御性字段片段及上游记录摘要。镜像先独立观察，可靠映射后通过审计操作归并关联并保留旧身份和来源引用。公开状态为 `reported`、`public`、`withdrawn` 或 `unknown`，可见性为 `available`、`unavailable` 或 `unknown`。摄取失败保留前次状态及其时间。

组件名称和版本由生态专用规则处理。Maven 使用 groupId 与 artifactId，Composer 使用 vendor 与 package。原生中间件使用厂商和产品坐标。保留 Maven 与 Composer 的版本比较差异、预发行规则及区间端点。CPE 映射通过别名保留，无法确认的名称保存在来源快照及声明值中，由分析员核对后创建组件或映射。版本解析失败时不参与确定性版本命中。

中国版的 `china_advisory_snapshots` 为 `source_snapshots` 的一对一扩展，以 `snapshot_id` 为主键和外键，含 `title`、`published_at? date`、`cve_id?`、`disclosures jsonb`。CVE 格式和披露数组受检查约束，`cve_id` 建索引，用于关联已观察到的国际条目。原生编号保存在 `source_records.external_key`，与来源组成唯一键。公告可早于国际目录入库，映射文本保留公告原值。每次读取当前记录均经来源的 `current_snapshot_id`。

披露位置保存在各自快照的声明中。国际条目来自 `intelligence_claims.evidence_locator`，中国公告来自 `disclosures[].evidence_location`。核查只读取这些元数据。未写入核查行表示待核查，计数为零表示已检查该快照且无声明。每个快照仅保存最近一次规则版本的核查标记，新规则可以更新该标记。公告修订沿用不可变快照，保留各版原始声明与定位。对同一规则版本重复回填不更新时间。

## 研判、研究记录与日报

| 表 | 字段与关联 | 唯一约束与索引 |
| --- | --- | --- |
| `model_profiles` | `key, provider, model_id, config_version, secret_ref, endpoint_key, budget_policy jsonb`。配置只含凭据引用。每个版本独立保存 | U(key,config_version)，部署配置决定当前启用的版本 |
| `ai_runs` | `job_id FK, model_profile_id FK, agent_key, prompt_version, schema_version, vulnerability_revision_id? FK, artifact_revision_id? FK, snapshot_id? FK source_snapshots, inputs jsonb, input_hash, requested_by FK users, call_started_at?, output? jsonb, usage? jsonb, provider_request_id?, completed_at?` | U(job_id)，I(agent_key,created_at)，各目标 FK 建索引 |
| `ai_reviews` | `ai_run_id FK, reviewer_id FK users, decision, note?`。追加记录，按最新审阅呈现状态 | I(ai_run_id,created_at DESC,id) |
| `research_tasks` | `vulnerability_id FK, owner_id FK users, title, objective, status, lock_version` | I(vulnerability_id,status)，I(owner_id,status) |
| `china_observations` | `snapshot_id FK china_advisory_snapshots, recorded_by FK users, method_kind, outcome, environment_summary, evidence_summary, observed_at, created_at` | 索引覆盖快照与登记日期。查询按公告聚合历次快照的人工观察。 |
| `research_results` | `research_task_id FK, recorded_by FK users, supersedes_id? FK 同表, method_kind, environment_summary, observed_at, outcome, evidence_summary text` | I(research_task_id,observed_at)，U(research_task_id,id)，同任务复合 FK 校验更正归属，supersedes_id 非空时 U |
| `reports` | `report_date, timezone, window_start, window_end, current_draft_id? FK, published_revision_id? FK, published_at?, published_by? FK users, lock_version` | U(report_date)，I(published_at) |
| `report_revisions` | `report_id FK, revision_no, generated_by? FK users, ai_run_id? FK, body_markdown, input_manifest jsonb` | U(report_id,revision_no)，I(ai_run_id) |
| `report_items` | `report_revision_id FK, vulnerability_revision_id? FK, vulnerability_id? FK, china_snapshot_id? FK, priority?, rank, reason jsonb`。国际条目通过复合 FK 绑定所属 CVE 修订，中国条目引用已保存的公告快照，CHECK 限定两种目标互斥 | U(report_revision_id,vulnerability_id)，U(report_revision_id,china_snapshot_id)，U(report_revision_id,rank) |
| `workspace_settings` | `singleton boolean, timezone, intel_auto_sync?, auto_triage_owner_id? FK users, schedule_enabled, daily_time, next_daily_due_at?, notifications_enabled, settings_version, changed_by FK users` | PK(singleton) 且 CHECK singleton 为真 |
| `notification_deliveries` | `report_revision_id FK, channel_key, event_key, state, delivery_generation, accepted_at?, confirmation_due_at?, confirmed_at?, provider_ref?, last_error_code?` | U(event_key)，U(report_revision_id,channel_key)，I(state,confirmation_due_at) |
| `notification_dispatches` | `job_id PK FK jobs, delivery_id FK notification_deliveries, generation`，不可变的各代任务映射 | U(delivery_id,generation) |

迁移 0009 通过 `ai_runs_agent_target` 约束限定每次调用只绑定一个目标。目标可为 CVE 修订、材料修订或公告快照，快照外键有独立索引。披露建议从运行的固定摘录中读取位置，采纳时追加一条 `ai_reviews`。读取时按审核时间和 ID 选择该次运行的最新决定，分别计算当前视图和指定快照的人工判断。按 Agent 类型校验具体目标，`inputs` 固定证据清单或有权限访问的短脱敏片段。模型原始失败响应不入库。人工审阅决定为 `accepted`、`rejected` 或 `needs_changes`。日报编辑可引用同一份入选 CVE 修订的已采纳研判，并将 `ai_run_id` 保存到新版本。专用日报 Agent 属于后续扩展。日报指针、条目的 CVE ID 与修订 ID、研究结果替代关系均通过复合外键验证归属。修订号分配在所属主记录加锁后进行。已发布版本替换时追加修订并审计，旧通知继续关联旧版本。首次建档固定日报时区与窗口，后续草稿沿用。

研究任务状态为 `open`、`in_review`、`closed`。结果值为 `confirmed`、`inconclusive`、`failed`，表示人工验证目标的结果。通知状态为 `pending`、`accepted`、`confirmed`、`failed`、`unknown`。

## 用户、任务与审计

| 表 | 字段与关联 | 唯一约束与索引 |
| --- | --- | --- |
| `users` | `login_key, password_hash, role, active, last_login_at?`。role 为 admin 或 analyst | U(login_key) |
| `jobs` | `kind, dedupe_key, request_hash?, payload jsonb, requested_by? FK users, state, run_after, attempt_count, max_attempts, dispatch_token?, dispatch_until?, lease_token?, lease_until?, last_error_code?, finished_at?, result_ref? jsonb` | U(kind,dedupe_key)，I(state,run_after)，I(state,dispatch_until)，I(state,lease_until)。摄取任务按来源键建立 running 状态部分唯一索引 |
| `job_attempts` | `job_id FK, attempt_no, started_at, ended_at?, outcome?, error_code?, worker_id` | U(job_id,attempt_no)，I(started_at) |
| `audit_events` | `actor_user_id? FK users, actor_service?, request_id?, action, object_type, object_id, idem_scope?, idem_key?, request_hash?, response_ref? jsonb, safe_details jsonb, occurred_at` | idem_key 非空时 U(idem_scope,idem_key)，I(object_type,object_id,occurred_at DESC)，I(actor_user_id,occurred_at DESC)，I(request_id) |

任务 payload、result_ref 与审计对象按注册类型校验。业务关联优先使用真实外键。活动租约的状态和令牌在同一条件更新中校验。认证会话与请求计数存 Redis。签名通知回调重放经数据库的当前代数、领取状态和行锁去重。来源数据、人工认定、工作流状态和业务幂等键在 PostgreSQL 持久化。快照和 AI 输入的保留期限由来源条款及工作区策略确定。清理前检查活动引用。快照清理原文时清空正文并记录 purged_at，保留可依法持有的来源标识、摘要和时点。
