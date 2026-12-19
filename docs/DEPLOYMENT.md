# 部署设计

本文规划 Phase 1 起的 Compose 部署。开发环境为 Ubuntu 24.04 WSL。VPS 是后续可选运行位置。

## 本地与 VPS

| 项目 | WSL 本地 | VPS |
| --- | --- | --- |
| Web 与 API | Vite 开发服务器与代理，同源调试，端口绑定 127.0.0.1 | 反向代理容器提供静态资源、TLS 以及 `/api` 转发 |
| 核心 Compose 服务 | API、调度、Celery Worker、PostgreSQL、Redis | 使用相同服务边界和应用镜像，固定发布标签 |
| 可选服务 | n8n、真实模型与 Telegram 可关闭，测试使用合成夹具和适配器替身 | 按需启用 n8n，按工作区策略配置模型接口、Telegram 和源站访问 |
| 持久化 | Docker 命名卷存储 PostgreSQL，Redis 可启用 AOF | PostgreSQL 有持久卷、加密备份和恢复演练，Redis 持久化降低会话和队列重建影响 |
| 暴露和出站 | 本地代理及调试端口按需开启，默认私有网络 | 外部入口为反向代理 HTTPS，PostgreSQL、Redis、Worker 和 n8n 管理入口只在私网或经受控访问 |
| 运行工具 | WSL 内使用 Docker Engine 与 Compose 插件，或 Windows Docker Desktop 的 WSL 集成 | Docker Engine 与 Compose 插件 |

开发文件建议保存在 WSL 的 Linux 文件系统。Phase 1 使用 Python 3.12、Node.js 22 及固定镜像版本，应用依赖随锁文件管理。启动命令见 [README.md](../README.md)。开发过程中可使用 Compose 启动依赖并独立运行热更新的前端和后端。

## 配置与启动顺序

- 非机密配置覆盖工作区时区、来源策略、限流、任务并发、配置的模型端点标识和通知开关。数据库、Redis、模型及集成密钥经权限受限文件或密钥注入机制提供。仓库模板使用空值或本地示例。
- 启动 PostgreSQL 与 Redis，等待健康检查。以迁移账号运行一次 Alembic 升级，完成后启动 API、Worker 和调度进程，通过交互式引导创建管理员。就绪探针校验数据库、Redis 和迁移版本。应用使用独立权限账号。
- n8n 使用独立卷保存工作流与凭据。领取发送权的事件去重记录持久化在 CIW PostgreSQL。CIW Worker 提交事件键、投递代数、报告版本 ID、标题和工作台链接，使用固定超时和 HMAC。n8n 在调用 Telegram 前用签名回调领取该事件代数唯一的发送权，回调 `accepted`、`confirmed`、`failed` 或 `unknown`。CIW 接收回调时校验状态转换，确认后拒绝降级。重复事件返回已知状态，发送结果不明交由人工核对。对已确认未发送的事件，重试可沿用事件键并递增投递代数，回调携带代数以排除迟到结果。配置步骤见[通知工作流](NOTIFICATIONS.md)。
- 日报的 `timezone`、`daily_time` 和是否发送通过工作区配置控制。通知按公开链接配置启用，不将令牌放入消息。通知正文采用最小元数据。VPS 开启通知时，可选附加已配置的工作台链接。

## 发布与恢复

部署前备份 CIW 数据库、n8n 数据库与密钥引用配置。对新增迁移先在恢复副本上演练。升级时暂停调度和 Worker，应用迁移并验证新版本，再恢复任务领取。监控 HTTP 错误率、来源新鲜度、任务积压、回收次数、模型成本以及通知失败。回滚优先使用向后兼容的版本。不兼容迁移使用已演练的恢复流程，并检查停机期间写入的任务和外部投递状态。

恢复演练检查数据库、快照及引用完整性、日报状态和 Redis 丢失后的任务重派。记录恢复时间和数据恢复点，再根据实际卷规模定备份周期与保留策略。

## Docker 连接和代理

在开发终端先执行 `docker info`。连接默认 Unix socket 失败时，检查本机 Docker Engine 服务状态或 Docker Desktop 的 WSL 集成，并确认 `docker context ls` 指向正在运行的服务。守护进程可连接后，可单独执行 Compose pull 或 build 定位外网访问问题。使用本机另一个已配置的 Engine 时，通过其 Docker context 或当前命令的 DOCKER_HOST 选择。

如果 WSL 通过 `pon` 和 `poff` 切换代理，先在定义这些命令的交互终端确认代理状态，再运行需要访问镜像仓库的命令。仅修改当前 shell 的代理时，独立 Docker 守护进程可能仍需配置代理。守护进程和本机回环访问分别验证，并按实际环境设置 NO_PROXY。密钥及代理凭据通过本机配置管理。

Phase 2 情报 Worker 对登记的官方 HTTPS 接口发起连接。当前采集适配器直接校验域名、解析地址和 TLS，不读取终端的代理变量。受限网络下需要为 Worker 提供到登记源站的出站路径。连接失败可在「数据来源」查看任务错误，修复网络后从上一次已提交的游标继续。

## Phase 3 本地配置

中国公告通过一次性导入写入已有 PostgreSQL 卷。更换应用版本前备份数据库，Phase 3 的迁移版本为 0005，当前版本见下文部署步骤。导入命令和允许的来源格式见[中国来源说明](CHINA_SOURCES.md)。

如需启用 AI，在项目 `.env` 设置 `CIW_AI_ENABLED=true`、`CIW_AI_ENDPOINT`（完整 chat/completions URL）、`CIW_AI_MODEL`，按服务要求设置 `CIW_AI_API_KEY`，然后重新运行 Compose。端点须可从 Worker 访问，远程服务使用 HTTPS，HTTP 仅接受回环地址，容器中的回环地址指向容器自身。Compose 仅向 Worker 注入模型密钥。服务端只发送限定的证据字段与经确认的脱敏片段。

## Phase 4 的本地预览与 VPS 部署步骤

本地从[情报日报](http://localhost:5173/#/reports)选日期和 IANA 时区生成草稿。定时生成与发布通知是两个独立开关，初始均关闭。默认统计时区为 Asia/Shanghai，启用日程后默认每天 08:00 生成前一自然日的草稿。人工发布后，只有已启用的通知才会生成投递事件。[可选 n8n 部署及回执](NOTIFICATIONS.md)

VPS 可复用同一套 Compose 服务。使用固定版本的源码和本地验证过的镜像，将私有 `.env` 权限设为 0600，设置不同的数据库口令、`CIW_COOKIE_SECURE=true` 和实际 HTTPS 源站 `CIW_WEB_ORIGIN`。构建 `apps/web` 的静态文件并将 `dist/` 部署到 Web 根目录。反向代理仅将 `/api/*` 转发到回环地址的 API 端口；`/#/` 路由由浏览器处理。例如，使用 Caddy 的主机可按以下配置替换域名和静态目录。

```caddyfile
ciw.example.org {
    handle /api/* {
        reverse_proxy 127.0.0.1:8000
    }
    handle {
        root * /srv/ciw/dist
        file_server
    }
}
```

核心服务采用 README 的 Compose 启动命令。迁移目标为 `0013`，新增 NVD 历史补采的月份断点与逐 CVE 核查记录。0012 新增绑定中国公告快照的人工核查记录。0010 登记 NVD、OSV 和 EPSS 三个来源，0011 保存工作区采集开关和自动研判的授权管理员。0009 给模型运行增加来源快照目标。已有披露建议时降回 0008 会触发旧表约束，PostgreSQL 会回滚该次降级。需要回退应用和数据库时可使用升级前的备份。部署后从主机检查 `/health/ready`，从 HTTPS 网页验证登录、Cookie 和日报查询。数据库、Redis、n8n 管理端口保留在私网或回环地址。n8n 默认使用独立卷，Telegram Bot 凭据保存在 n8n。

Compose 中的 `nvd-history` 服务受工作区自动采集开关与 NVD 来源启用状态控制。它在浏览器关闭后继续运行，与实时采集共享 Redis 请求配额，按 PostgreSQL 中的断点恢复。每页公告、核查结果和断点同时提交。上游限流时保存重试时间，分页变动导致月末数量对不上时从该月首页重新核对。管理员可以在系统设置中暂停或恢复自动采集。

0008 将核查表与历史回填分开。升级后可执行以下命令，每批最多处理 100 个已存快照，一次运行至多 5 批。中断后重复执行即可从待处理项继续。再用 `--coverage-only` 或工作台的「数据来源」核对剩余数量。回填只访问本地 PostgreSQL，无需代理。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml exec -T api python -m ciw.disclosure_review --batch-size 100 --max-batches 5
```

### 数据库恢复演练

从项目根目录运行，备份放在私有目录。恢复使用独立演练库与相同大版本的 PostgreSQL，先建立迁移账号和应用角色。用 `--no-owner` 在演练库重建对象；验证应用账号访问时也需在目标库配置运行时权限，参考 Compose 初始化脚本。

```bash
umask 077
docker compose --env-file .env -f infra/compose/compose.yaml exec -T postgres pg_dump -U ciw_owner -d ciw -Fc > ciw-backup.dump
pg_restore --list ciw-backup.dump
# ciw_restore 为独立空库；连接参数通过 PGHOST、PGPORT、PGUSER 等指定。
pg_restore --exit-on-error --no-owner -d ciw_restore ciw-backup.dump
```

在恢复副本运行 Alembic 升级和 `alembic check`。核对两个目录的条数、抽查来源快照、日报的草稿与已发布版本、未完成投递的代数和确认状态，再决定切换时间。生产切换前暂停写入及调度并取得最终备份，恢复后先核查投递状态，再启用发送。另行备份 n8n 数据卷和加密密钥。上述数据库演练已在 WSL 的独立 PostgreSQL 实例验证，实际 VPS 的域名、TLS 和外部投递须在目标环境验收。
