# 数据源目录

各来源上线前核对当前条款、配额和可存范围。已接入 CVE Program、CISA KEV、GitHub Advisory Database、NVD、OSV 和 FIRST EPSS。厂商公告与人工披露登记为后续接入。中国版已添加经复核的 CNVD 摘录与 CNNVD 本地元数据导入，覆盖范围见[中国来源调研](CHINA_SOURCES.md)。每个来源实例使用持久的 `data_sources.key`。

| 来源键 | 主要内容和权属 | 同步与标识 | 官方入口 |
| --- | --- | --- | --- |
| `cve_program` | CVE ID、CNA 记录及 CVE 生命周期。作为 CVE 状态首选来源。 | 以 CVE ID 标识记录，初始读取最近一次官方增量，后续比对已提交的上游提交游标并断点续传。 | [CVE List V5](https://github.com/CVEProject/cvelistV5) |
| `cisa_kev` | 在野利用的目录证据，支持 KEV 状态。 | 全量目录按 CVE ID 记录。仅在成功解析完整目录后更新覆盖和缺席状态。 | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `github_advisory` | GHSA、CVE 别名与开源生态影响范围，首批覆盖 Maven 和 Composer。 | 以 GHSA ID 标识，首次读取最近 30 天更新的已审阅公告，增量窗口重叠 24 小时。读取两个生态后提交水位，保留撤回状态。 | [GitHub Advisory Database](https://github.com/advisories) |
| `cnvd`、`cnnvd` | 国内漏洞库原生编号、公告时间、官方详情地址及明示的 CVE 和披露状态。 | 本地受控导入，按来源键和原生编号去重，保留更正快照。 | [调研和导入说明](CHINA_SOURCES.md) |
| `osv` | Maven、Packagist 公告、CVE 别名、明确的受影响版本与范围。无 CVE 对应时保留来源快照。 | 首次读取两个生态最近 7 天修订的记录，增量窗口重叠 24 小时。按生态、修改时间、记录编号断点续传。 | [OSV 数据发布说明](https://google.github.io/osv.dev/data/) |
| `nvd` | 英文描述、发布时间、NVD 分析状态、CVSS 3.0 / 3.1 / 4.0。各评分原始发布方及位置保存在快照。 | 修订增量首次取最近 7 天，后续重叠 2 小时，单个窗口最多 30 天，每 2 小时同步。另按 NVD 首次发布日期从当前月逐月补采历史，两路共享配额，分别保存断点。 | [NVD API](https://nvd.nist.gov/developers/vulnerabilities) |
| `epss` | 已入库 CVE 的未来 30 天利用概率、百分位和评分日期。 | 每日查询前一个 UTC 日发布的分值，每次最多 50 个本地 CVE。分页固定日期并累计已查询和有评分条数，缺失记录保留已有的带日期观察。 | [FIRST EPSS API](https://www.first.org/epss/api) |
| `vendor_*` | 官方公告、受影响范围与修复版本，优先用于该厂商所维护产品的版本声明。 | 每个厂商独立适配，以公告 ID 为先，缺乏稳定 ID 时使用规范 URL。 | [Apache 安全公告](https://www.apache.org/security/)、[PHP 安全信息](https://www.php.net/security/) |
| `analyst_metadata` | 分析员登记公开材料状态和证据指向。 | 记录人工来源、关联 CVE 或 GHSA、观察时点和证据位置。当前规划可先从已接入公告的引用元数据获得材料线索。 | 由分析员提供可审阅的公开指向 |

## 归一与状态

- 对所有声明保存来源记录、正文摘要、版本、采集时间、声明位置和解析器版本。只持久化允许保存的响应片段。采集过程记录游标、成功率和最后成功时间。
- CVE 生命周期优先使用 CVE Program。严重性展示受支持 CVSS 的原始分值、评分人和版本。规范投影同一 CVSS 版本优先使用维护方或 CNA 的评分，再使用 NVD 或 GHSA，多个版本以部署定义的受支持版本顺序选择。来源分歧可查看。
- 影响范围优先使用明确对应组件的维护方声明，再用 GHSA 的生态坐标与版本范围，其后使用 CNA 和 NVD 的解析结果。冲突使用独立声明，并将可能改变组件命中的冲突标记为待确认。
- 公开材料采自上游引用或人工提供的披露元数据。含标签的引用可支持 `reported`，明确披露声明才支持 `public`。撤回须有明确来源，采集失败时保留原观察和时间。
- 遇到 429 按服务方配额、Retry-After 和退避间隔重试。游标窗口设重叠，依靠快照和声明唯一键去重。拒绝、撤回、已消失和暂时不可用分别记录。实时统计保留更新时间及覆盖范围。

Phase 2 保存防御性字段片段和上游结构化记录摘要。CVE 公告的引用标签形成材料提及记录。CISA ADP 的 SSVC 评估可单独提供已公开 PoC 的依据，保留相应公告快照和判断位置。[披露维护说明](DISCLOSURE_COLLECTION.md)

NVD 与 EPSS 共用来源同步的管理员权限、定时开关和退避逻辑。每页的快照、声明、投影和游标在一个事务内提交。任务达到单次页数预算时会保留游标，启用自动同步后约一分钟再排队。EPSS 以已写入本地目录的 CVE 编号为覆盖范围，扫描时新增且排序在游标之前的编号在下一次扫描补齐。使用 NVD 数据的本产品未获 NVD 认可或认证。

首次收录与公告修订时核查 CVE Program、CNVD 和 CNNVD 的明确披露声明。来源页按已存快照统计核查进度，包含历史版本及零记录来源。核查规则、历史回填和后续 AI 审核设计见[披露维护说明](DISCLOSURE_COLLECTION.md)。
