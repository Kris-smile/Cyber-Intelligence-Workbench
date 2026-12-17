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
