# 离线组件清单验证

在修复验证中心打开一个 CVE 核查任务。先核对厂商公告，选择你期望在修复后看到的准确 Maven 或 Composer 包版本。准备对应资产的 CycloneDX JSON 软件物料清单，并保留其生成时间和环境记录。

从项目根目录构建固定验证程序。容器仅从标准输入读取清单。

```sh
docker build -t ciw-inventory:1 infra/lab
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 16 --memory 96m --cpus 0.5 \
  ciw-inventory:1 'pkg:maven/your.group/your-artifact@1.2.3' < inventory.json > result.json
```

将示例坐标和版本替换为核查目标。清单须在 8 MiB 内，支持顶层、嵌套和根组件里的简单包坐标。输出记录 UTC 时间、预期版本、观察结论及清单 SHA-256。在任务的验证结果表单导入 result.json，复核环境和资产归属后保存。若需要修订，可以追加一条更正记录。

| 结论 | 含义 |
| --- | --- |
| confirmed | 清单对该坐标的唯一明确版本等于预期版本。 |
| failed | 清单对该坐标的唯一明确版本与预期版本不同。 |
| inconclusive | 清单缺少该坐标、版本含糊或同时声明多个版本。 |

该记录确认的是所提供清单的内容。资产实际运行的版本、清单时效与修复效果需要单独核实。

## 按漏洞修订核对资产

漏洞详情可下载该修订的 JSON 清单规则。历史列表提供指定修订的下载入口。规则引用当时公告声明的快照与版本范围。撤回的漏洞导出空规则，有分歧或未解析的范围计入未覆盖数。空规则的结论为证据不足。

把规则保存为当前目录的 `rule.json`，用同一个固定验证器核对自有资产的 CycloneDX 清单。容器只读挂载这一份规则，通过标准输入读取清单。

```sh
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 16 --memory 96m --cpus 0.5 \
  --mount "type=bind,src=$PWD/rule.json,dst=/tmp/rule.json,readonly" \
  ciw-inventory:1 --rule /tmp/rule.json < inventory.json > result.json
```

此模式回答“清单版本是否命中所列范围”。`confirmed` 表示匹配到受影响声明，`failed` 表示对清单中对应坐标逐项比较后均在范围外，`inconclusive` 表示证据不足。相同版本字符串可直接比较，最多四段的标准数字版本按数字逐段比较。带限定符的版本次序需由维护人员按生态规则核对。结果附漏洞编号、修订号和两个输入文件的 SHA-256；导入前核对所属任务与资产环境。

Docker 客户端和 Engine 使用不同文件系统时，可将两个文件通过标准输入传入。两个文件名须分别为 `rule.json` 和 `inventory.json`。容器直接读取普通文件内容。

```sh
tar -cf - rule.json inventory.json | docker run --rm -i --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 16 --memory 96m --cpus 0.5 \
  ciw-inventory:1 --bundle > result.json
```
