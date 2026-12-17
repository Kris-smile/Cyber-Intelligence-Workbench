# 已发布日报的 Telegram 通知

工作区“发布时通知”初始关闭。启用后，每次发布一个新的日报修订，数据库在同一事务中登记该修订的 Telegram 事件和派发任务。事件只携带报告版本、日期标题和可选的工作台地址。重新发布同一修订复用原事件。通知开启前已经发布的修订不会自动补发。

## 本地接入

1. 在项目的私有 `.env` 中分别设置 `CIW_N8N_OUTBOUND_SECRET`、`CIW_N8N_CALLBACK_SECRET` 和 `CIW_N8N_ENCRYPTION_KEY` 为三个独立随机值，每个至少 32 字节。前两项分别用于 CIW 向 n8n 签名以及 n8n 向 CIW 签名，第三项用于 n8n 本地凭据库加密。
2. 可选 Compose 文件默认使用已验证可导入工作流的 n8n 2.50.15 镜像并固定 digest；可通过 `CIW_N8N_IMAGE` 指定其他兼容版本。设置 `CIW_N8N_WEBHOOK_URL=http://n8n:5678/webhook/ciw-report`、`CIW_TELEGRAM_CHAT_ID` 为目标会话编号。可选的 `CIW_PUBLIC_BASE_URL` 指向收件人能访问的工作台根地址，链接固定到本次发布的修订，留空时消息仅含日报标题。
3. 在项目根目录启动可选容器并导入工作流。n8n 使用独立命名卷保存自己的 SQLite 数据库与加密凭据，管理端口默认绑定本机回环地址。

```bash
docker compose --env-file .env -f infra/compose/compose.yaml -f infra/compose/n8n.yaml up -d --build
docker compose --env-file .env -f infra/compose/compose.yaml -f infra/compose/n8n.yaml exec -T n8n sh -c 'cat > /tmp/ciw-report.json && n8n import:workflow --input=/tmp/ciw-report.json' < infra/n8n/report-telegram.json
```

4. 使用本机 n8n 管理界面配置管理员账号，在导入工作流的 Telegram 节点绑定自己的 Telegram Bot 凭据。确认目标会话后发布并启用该工作流，然后在 CIW 的工作区设置开启发布通知。n8n 的执行环境允许该工作流读取已配置的环境变量并使用 Node.js 的 crypto 模块。该实例的工作流编辑权限仅授予受信任管理员。[本机 n8n](http://localhost:5678)
5. 单独备份 n8n 卷、加密密钥和 CIW 数据库。恢复后先核对投递记录和目标会话，再启用工作流。外部部署使用私网服务地址或 HTTPS，CIW 传输端不跟随重定向。能收到链接的收件人仍需登录 CIW。

## 去重和回执

事件体为包含 `event`、`timestamp` 和 `signature` 的 JSON 信封。`event` 是原始 UTF-8 JSON 字符串，签名输入为十进制 UNIX 秒数、一个句点和原始字符串字节，算法为 HMAC-SHA256，输出为小写十六进制。接收方校验五分钟时钟窗口。使用两个方向的独立密钥。

n8n 校验通过后调用 `POST /api/v1/integrations/n8n/delivery-status`，使用请求头 `X-CIW-Timestamp`、`X-CIW-Signature` 签名原始 JSON 请求体。回执含 `event_key`、`generation` 及 `status`。Telegram 确认回执另附数字消息 ID 字符串 `provider_ref`。

| 阶段 | 状态与恢复 |
| --- | --- |
| CIW 排队和送达 webhook | Worker 最多尝试三次派发同一事件代数。HTTP 接收与消息送达分别记账。 |
| n8n 申请发送 | n8n 在 Telegram 节点前发送 `accepted`。CIW 对事件行加锁，第一次申请持久化 `accepted` 并返回 `data.send_allowed=true`。同代数重放、并发重试与旧代数申请返回 false，工作流停止。 |
| Telegram 返回 | 获得 Telegram 数字消息 ID 时回调 `confirmed`，其余不确定情况回调 `unknown`。确定未发送的连接配置错误记为 `failed`。 |
| 回执丢失或 n8n 中断 | 从发出请求或领取发送权起十分钟未收到下一回执，调度进程将该代数标记为 `unknown`。迟到的同代确认可补记，已确认的消息保留最终状态。 |
| 人工重试 | 管理员先在 Telegram 和 n8n 核对未发送，再以当前代数、核对依据和幂等键请求重试。系统原子递增代数并创建独立任务，旧代回执不再改变状态。 |

发送领取记录保存在 CIW PostgreSQL，由 n8n 通过签名 HTTP 回调访问。CIW 和 Telegram 之间没有分布式事务。若 Telegram 已接受消息但确认丢失，工作台显示未知，需核对后决定是否新开一代。人工处理应从 CIW 入口发起，避免直接在 n8n 中从 Telegram 节点重跑。新环境可先保持工作流未激活，用本地回执测试核对重复事件和超时。[工作流文件](../infra/n8n/report-telegram.json)
