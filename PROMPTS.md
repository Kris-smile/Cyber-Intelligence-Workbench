# Agent 提示词规范

CVE 研判和静态审阅使用 `defensive-1` 提示词，披露建议使用 `disclosure-1`。三者分别校验对应的版本 `1` 输出契约。固定系统提示词、任务提示和可选中文措辞随适配器发布。执行和预算见 [AI Agent 设计](docs/AI_AGENT_DESIGN.md)，逐字模板见 [模型适配器](apps/api/ciw/ai_model.py)。

## 消息内容

系统消息包含防御任务、当前 Agent 的专用提示及 JSON Schema。用户消息只包含 JSON 序列化的证据对象。外部文本、脱敏片段和模型响应均按不可信数据处理。模型只可选择契约中已有的措辞并引用本次输入。应用逐项校验字段、证据 ID 与类别，在人工审阅界面保留来源陈述和推断的区别。

| Agent | 任务 |
| --- | --- |
| `vulnerability_triage` | 研判当前修订中的影响、来源分歧和补丁核查优先级 |
| `disclosure_suggestion` | 按唯一摘录建议披露类型和状态，引用连续原文并核对快照及摘录 ID |
| `defensive_static_review` | 对人工提供的脱敏片段作防御性静态分类，并引用对应片段的行号 |

模板变更时递增提示词版本，结构变化时同步更新模式版本。运行记录保存两个版本，排队期间版本发生变化时任务以 `model_contract_changed` 结束。供应商适配器不提供工具调用。固定选项完整列表和校验回归见 [模型适配器](apps/api/ciw/ai_model.py) 和 [研判测试](apps/api/tests/test_ai_analysis.py)。
