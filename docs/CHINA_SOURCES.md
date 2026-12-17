# 中国漏洞情报来源与导入

核查日期为 2026-12-17。中国版按发布机构和漏洞库原生编号收录公告。一个国内编号可以有来源明确给出的 CVE 映射。查询结果中的空值表示该份公告没有提供 CVE；产品所属国家、地理影响范围或全球其他数据库的收录状态需要各自的证据。

## 可核验的来源与覆盖

| 来源 | 核查结果 | 当前接入方式 |
| --- | --- | --- |
| 国家信息安全漏洞共享平台（CNVD） | CNCERT 公开公告明确使用 CNVD 编号，也将其用于国际产品和国产软件。CNCERT 还提供 CNVD 漏洞周报目录。本次请求 CNVD 主站时返回 HTTP 521 和浏览器校验页面。 | 可从可访问的 CNCERT 官方公告核对原生编号，或由操作员导入获准保存的 CNVD 元数据。已内置两条可追溯观测。 [CNVD](https://www.cnvd.org.cn/) · [CNCERT 漏洞公告目录](https://www.cert.org.cn/portal/yjtb/ldtb/A001001001index_1.htm) · [CNVD 周报入口示例](https://www.cert.org.cn/portal/tsbg/aqbg/zb/2026/12/d75c13347c6640ca9e6cc8c85df91b30.htm) |
| 国家信息安全漏洞库（CNNVD） | 中国信息安全测评中心门户列有该库；漏洞库主页以 JavaScript 展示数据，公开导航包含漏洞信息列表、详情和数据下载。本次未核实可无凭据批量同步并再分发的授权，也没有核实适合随项目分发的具体条目。 | 支持本地导入授权元数据，保留 CNNVD 原生编号、官方详情链接及来源明确列出的 CVE。初始 CNNVD 记录数为零。 [中国信息安全测评中心](https://www.itsec.gov.cn/) · [CNNVD 漏洞列表](https://www.cnnvd.org.cn/frontend/loopholeList) · [CNNVD 数据下载入口](https://www.cnnvd.org.cn/frontend/dataDownLoad) |
| openEuler 社区安全公告 | 社区公开发布发行版补丁公告，可补充国产发行版的版本和修复信息。一份补丁公告可能涉及多个 CVE。 | 作为后续发行版公告来源候选。接入时需要保存公告与多个 CVE 的关系和版本字段。 [openEuler 安全公告](https://www.openeuler.org/zh/security/security-bulletins/) |

## 两条可复核的观测

| 原生编号 | 来源明确记载的事实 | 工作台展示 |
| --- | --- | --- |
| CNVD-2025-06036 | CNCERT 刊登的 CNVD 公告《关于 Foxmail 邮件客户端存在跨站脚本攻击漏洞的安全公告》标注发布时间 2025-04-10。页面正文给出 CNVD 编号，并说明观察到攻击和厂商已修复。该页正文未列 CVE 或公开 PoC/EXP。网页路径中的年月与正文发布时间不同，数据使用正文日期。 | 中国版可以通过 Foxmail 或原生编号找到这条记录；保留空 CVE，PoC/EXP 列没有公开披露证据。 [CNCERT 公告](https://www.cert.org.cn/portal/yjtb/ldtb/2026/3/351f0efa5ab44c5c9e4f0e0230d67e68.htm) |
| CNVD-2026-50953 | 2026-12-11 的 CNVD 公告明确给出 Microsoft .NET Framework 漏洞对应 CVE-2026-142748，并写明“漏洞技术细节与PoC已公开”。 | 中国版按 CNVD 编号展示，关联上述 CVE，PoC/EXP 列显示公开 PoC 和发布该声明的官方公告。 [CNCERT 公告](https://www.cert.org.cn/portal/yjtb/ldtb/2026/12/05e597f2f917428bb9e900d7f7e954a6.htm) |

两条记录均为人工核对的公告元数据摘录，只覆盖表中条目。中国版展示的“已公开”表示公告作出了该声明。公开材料的可用性和有效性不在这次核实范围内。

## 本地更新

在仓库根目录且 Compose 的 api 服务启动后，可导入随仓库提供的观测。导入时无需外网。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml exec -T api python -m ciw.china_import --curated
```

有合法保存与使用权限的操作员可将复核后的元数据整理为 JSON 数组。格式参考 [随附的已核实观测](../apps/api/ciw/china_curated.json)。以下命令将本地文件送入容器的标准输入。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml exec -T api python -m ciw.china_import /dev/stdin < advisories.json
```

| 字段 | 含义 |
| --- | --- |
| source_key / native_id | 必填。支持 cnvd 与 cnnvd。按来源校验 CNVD-YYYY-序号、CNNVD-YYYYMM-序号。 |
| canonical_url | 必填。指向这条记录的 CNVD 官方详情、CNCERT 的 CNVD 漏洞公告或 CNNVD 官方详情。核查网页、公告编号与内容由导入方负责。 |
| title / published_at | 公告标题为必填。发布日期按来源所示日期填写，未知时留空。 |
| source_updated_at | 可选带时区的来源修订时间，用于排序。未提供时按公告日期排序；两项都缺少时按观测顺序保存。 |
| cve_id | 来源明确给出映射时填写完整 CVE ID，否则留空。每条观测代表一个原生漏洞编号。 |
| disclosures | 按本公告明确描述填写。kind 为 poc、exp 或 unknown，status 为 public、reported 或 withdrawn。证据源使用当前条目的 canonical_url。未提及公开披露时使用空数组。 |
| disclosures[].evidence_location | 可选。公告摘要使用 `bulletin_summary`，公告正文使用 `bulletin_body`。请只在已核对具体章节时填写。缺少位置的旧摘录仍可导入，原快照继续保留。 |
| disclosure_excerpt | 可选的来源原文短句，用于分析员选择 AI 审阅的证据。含 `locator`（`bulletin_summary` 或 `bulletin_body`）和 `value`。最多 240 字符，接受限定中英文词汇组成的披露或修复状态短句。复杂长句可选取保留原意和否定词的连续原文。导入前核对章节和原文，并确认保存权限。 |

每份文件上限为 1 MiB、500 条。先验证整份输入，再在一个数据库事务中写入来源、快照、元数据、披露核查结果和审计事件，失败时整批回滚。相同内容和来源版本重复导入会复用快照及同一规则版本的核查结果。迟到的旧版本保留在历史中。来源修改时间相同但内容变化时，以后观测的新版本为准。例如，给旧摘录补录经核实的公告章节会追加一份本地快照，上游修订时间仍按公告所载。快照保存元数据摘录及其 SHA-256，摘要针对导入的 JSON。CLI 不联网，操作员在更新前核对官方公告。

短句和章节随快照共同计算摘要。旧文件省略 `disclosure_excerpt` 时保留既有快照标识。内置 .NET 公告保存正文短句“漏洞技术细节与PoC已公开”。导入保存在本地，使用模型时分析员需要在快照页选择短句并确认提交。

## 读取与关联

- `GET /api/v1/china/advisories` 支持 `source=cnvd|cnnvd`、`q`、`limit` 和 `cursor`。关键字匹配原生编号、映射的 CVE 和标题，按原生编号倒序分页。详情 `GET /api/v1/china/advisories/{native_id}` 同时提供最近 25 次快照。查询沿用会话认证和昂贵查询限额。
- 行的 `published_at` 是公告日期，`updated_at` 是当前快照的观测时间。`disclosure_evidence` 是结构化证据数组，条目中的 `source_url` 指向发布披露声明的公告，`snapshot_id` 可追溯至来源快照。有明确 CVE 时列表还可显示国际来源的证据。历史条目只展示该快照所载证据。
- `source_records(source_id, external_key)` 的唯一键提供原生公告身份。`china_advisory_snapshots.snapshot_id` 既是主键也是对 `source_snapshots.id` 的外键。标题、日期、可空的 CVE 和观测证据跟随快照。CVE 是用于按值关联的来源声明，同一条 CVE 后续进入国际库后即可匹配。仅导入中国公告不会创建国际版 CVE，也不会改变其风险排序。

## 后续接入选择

| 选择 | 收益 | 条件和代价 |
| --- | --- | --- |
| 本地导入经核实的官方公告元数据（当前） | 可立即收录无 CVE 编号的国内条目，能独立复核来源 | 有人工成本，覆盖与时效取决于导入频率 |
| 向 CNVD、CNNVD 申请增量供数 | 可能获得更稳定的条目、修订及撤回信息 | 需确认凭据、授权范围、可再发布字段、速率与历史保留期限，之后再启用定时任务 |
| 增加国内厂商或发行版源 | 可获得国内生态独有的版本、补丁和缓解公告 | 编号、许可和一对多 CVE 关系因厂商而异，需要单独验证 |
