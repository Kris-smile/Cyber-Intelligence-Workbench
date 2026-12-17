# 公告披露建议评估 · 2026-12-18

本次用五份 CNCERT 公告中的五句状态原文，测试本机 `Qwen2.5-0.5B-Instruct` 能否给出工作台可接受的披露建议。五次调用均完成，**通过输出契约校验的建议为 0/5**。五条结果均以 `model_invalid_output` 回退到“未知”。这项结果适用于本次模型、推理配置和提示词的组合。[样本及出处](../apps/api/evaluation/disclosure_cases.json) · [逐条运行记录](../apps/api/evaluation/qwen25-05b-run.json)

## 逐条结果

“未知”指该摘录没有充分说明公开披露状态。规则列取自已有结构化观测，反映工作台当前可展示的状态。首次入库时没有观测的条目取未知。

| 公告 | 摘录 | 参考标签（类型 / 状态） | 参考依据 | 规则 | 模型经校验后 |
| --- | --- | --- | --- | --- | --- |
| CNVD-2026-50953 | 漏洞技术细节与PoC已公开 | PoC / 已公开 | 此前复核的导入记录 | PoC / 已公开 | 未知 |
| CNVD-2026-19044 | 漏洞利用代码已公开 | 类型未知 / 已公开 | 待独立复核的初标 | 未知 | 未知 |
| CNVD-2026-27933 | 官方已发布更新补丁 | 未知 / 未知 | 待独立复核的初标 | 未知 | 未知 |
| CNVD-2025-06036 | 发布新版本修复该漏洞 | 未知 / 未知 | 待独立复核的初标 | 未知 | 未知 |
| CNVD-2021-95914 | 官方已发布补丁修复该漏洞 | 未知 / 未知 | 待独立复核的初标 | 未知 | 未知 |

已有复核记录的 1 条，模型漏报 1 条。另 4 条按初标计算，模型漏报 1/1 个披露阳性，误报 0/3 个阴性。后 3 条的标签恰好与回退值相同，因此分类结果呈现为 3/4 匹配。规则在两组分别匹配 1/1 和 3/4，其中第一条的标签与规则同源。独立盲标组目前为 0 条。

本批全部来自中文公告，未覆盖撤回声明或完整英文句子；评估单位是摘录。适配器不保存无效模型原文，记录中的原因只能定位至输出契约校验。现有结果支持保留人工审核。模型选型或比较不同提示词时，应使用更多经独立标注的公告。

## 耗时与费用

五条合计 10.29 秒，平均 2.06 秒，单条为 1.26–2.45 秒。计时从适配器发出请求起，模型已加载。输入共 2,524 tokens，输出 633 tokens，合计 3,157 tokens。推理使用本机缓存权重，外部 API 费为 0；电费、硬件折旧和人工成本未计量。目前没有人工审核耗时记录。

模型版本为 `Qwen/Qwen2.5-0.5B-Instruct@7ae557604adf67be50417f59c2c2f167def9a775`，CUDA FP16，贪心解码，使用模型随附的聊天模板。推理通过本机回环服务调用 Transformers 5.17.0 和 PyTorch 2.15.0。请求使用工作台的 `disclosure-1` 提示词和版本 1 契约。临时服务没有施加强制 JSON 语法约束。可通过原始记录中的数据集 SHA-256 核对本次输入。

## 复核与重算

在 `apps/api` 目录，使用已安装后端依赖的 Python 执行。以下命令读本地评估文件，无需启动数据库或模型。

```bash
python -m ciw.disclosure_eval score --run evaluation/qwen25-05b-run.json --input-price 0 --output-price 0
python -m ciw.disclosure_eval review --reviewer analyst-a --output /tmp/ciw-blind.json
python -m ciw.disclosure_eval review --reviewer analyst-b --show-run evaluation/qwen25-05b-run.json --output /tmp/ciw-assisted.json
python -m ciw.disclosure_eval score --run evaluation/qwen25-05b-run.json --reviews /tmp/ciw-blind.json --timings /tmp/ciw-assisted.json
```

盲标界面只展示原文、来源和位置，记录逐条标注耗时。带 `--show-run` 的流程同时展示模型判断与引文，记录辅助审核耗时。可用两个独立评审人避免先读答案影响参考标签。每条完成即保存，输入 `q` 可退出，同一评审人可续做。计时从原文展示到提交，包含中途停留。辅助审核结果单独绑定运行文件，不能作为盲标参考。两种时间和推理延迟分别统计。上面的零单价只对应这次本地运行的外部 API 费。

对另一个已配置的模型进行测量，可以显式提供兼容的 Chat Completions 地址和模型名。只向该地址发送所选数据集的合格摘录和证据标识。每句调用一次，最多 30 句。可选凭据由当前终端的 `CIW_EVAL_API_KEY` 提供。该命令独立于工作台运行设置。

```bash
python -m ciw.disclosure_eval run --endpoint "$MODEL_ENDPOINT" --model "$MODEL_ID" --output /tmp/ciw-another-run.json
python -m ciw.disclosure_eval score --run /tmp/ciw-another-run.json
```

按量计费时，用相同币种的每百万输入、输出 token 单价重算。缺少用量或价格时，报告会保留未计价条数。运行失败按失败计，规则与模型的成对比较只取有结果的同一批样本。正文里的“阳性”指 `public` 或 `reported`；`withdrawn` 和 `unknown` 是其余参考状态。各标签组分别列出类型与状态匹配率、未知计数、误报与漏报分母，整批另外汇总校验回退原因。
