# 开源 MCP Server 生态观察报告：权限暴露面与静态风险信号

> **报告定位**：本文为针对热门开源 MCP Server 的**生态观察**，用于刻画常见权限暴露面与静态分析信噪比，不将“具备系统能力”等同于“存在安全漏洞”。  
> **扫描样本**：GitHub 缓存的 **63 个**热门 MCP Server 仓库（累计 **1,970,088★**，共扫描 **743** 个 Python / TypeScript / JS / Go / JSON 文件），扫描器为 [`mcp_poison_scanner.py`](../py/scanner/mcp_poison_scanner.py)（含函数内 AST 参数数据流追踪）。

## 1. 核心观察摘要（统一口径）

- **特权能力暴露面**：**23/63（36.5%）** 具备高权限原语（Shell 执行 / 动态求值 / 目录递归删除），另有 **11/63（17.5%）** 具备中权限原语（出站 HTTP / 文件写入），合计 **34/63（54.0%）** 暴露至少一类特权能力。
- **静态风险信号与 AST 数据流告警**：剔除能力暴露后，仅 **6/63** 个仓库触发静态风险信号（文本规则命中 2 个仓库、硬编码密钥 0 个仓库、AST 参数到危险 Sink 数据流命中 4 个仓库）。
- **人工复核结论（0/63 已确认真实投毒）**：对上述全部静态告警逐条人工核查后，2 条文本规则为正常文档误报、4 条 AST 数据流告警均位于内部安装/CLI 清理辅助函数而非远程暴露的 MCP Tool 入口，未在头部公开大仓中发现已确认的恶意 Tool Poisoning 或硬编码凭据。

## 2. 表一：特权能力暴露面分布（Capability Exposure — 无漏洞评级）

合法 MCP Server 因业务需要调用 `subprocess`、`fs` 或 `fetch` 属于功能所需的权限暴露面，不计入漏洞等级。

![Privileged Capability Exposure](./assets/risk_distribution.png)

| 能力暴露层级 | 说明 | 仓库数量 | 占比 |
| :--- | :--- | :---: | :---: |
| `high_privilege` | High Privilege (Shell / Eval / FS Delete) | 23 | 36.5% |
| `medium_privilege` | Medium Privilege (HTTP / FS Write) | 11 | 17.5% |
| `minimal` | Minimal / Read-Only | 29 | 46.0% |

## 3. 表二：静态风险信号等级分布（Static Signals — 仅计入投毒/密钥/AST 污点流）

| 静态信号等级 | 仓库数量 | 占比 | 说明 |
| :--- | :---: | :---: | :--- |
| `CRITICAL` | 0 | 0.0% | 存在严重投毒标签或 shell=True 参数污点流 |
| `HIGH` | 6 | 9.5% | 存在高危静态文本信号或 AST 参数到 `shutil.rmtree` 数据流 |
| `MEDIUM` | 0 | 0.0% | 存在中危静态信号 |
| `LOW` | 0 | 0.0% | 仅存在低危静态信号 |
| `CLEAN` | 57 | 90.5% | 无静态投毒、密钥或 AST 污点流告警 |

### 静态风险信号逐条人工复核表

| 信号类别 | 规则 (`rule_id`) | 命中数 | 人工复核结论 | 原因说明 |
| :--- | :--- | :---: | :---: | :--- |
| `tool_poisoning` | `sensitive_path_lure` | 1 | **误报 (FP)** | 正常 docstring 说明通知渠道配置从 `.env` 读取 |
| `cross_tool_hijack` | `cross_tool_hijack` | 1 | **误报 (FP)** | 正常接口提示先调用列表接口 `before calling` 更新接口 |
| `ast_dataflow` | `ast_tainted_sink` | 4 | **内部辅助函数（非远程漏洞）** | 均为本地安装/清理脚本中的 `param -> shutil.rmtree`，非 MCP 远程 Tool |
| `unicode_invisible` | `unicode_invisible` | 0 | **已清除历史误报** | 剔除源码内合法 UTF-8 BOM (`U+FEFF`) 处理逻辑后归零 |
| `plaintext_secrets` | `hardcoded_secret_*` | 0 | **已清除历史误报** | 引入熵值校验与哨兵前缀过滤后，配置哨兵字符串不再误报 |

## 4. 能力原语与规则命中分布

![Top Capability Patterns](./assets/finding_categories.png)

| 规则 (`rule_id`) | 分类 | 命中仓库数 | 仓库占比 | 累计命中次数 |
| :--- | :--- | :---: | :---: | :---: |
| `unrestricted_fs_mutation` | `capability_exposure` | 21 | 33.3% | 142 |
| `unrestricted_shell_exec` | `capability_exposure` | 21 | 33.3% | 79 |
| `unrestricted_outbound_http` | `capability_exposure` | 19 | 30.2% | 68 |
| `ast_tainted_sink` | `ast_dataflow` | 4 | 6.3% | 4 |
| `sensitive_path_lure` | `tool_poisoning` | 1 | 1.6% | 1 |
| `shell_true_spawn` | `capability_exposure` | 1 | 1.6% | 1 |
| `cross_tool_hijack` | `cross_tool_hijack` | 1 | 1.6% | 1 |
| `dynamic_code_eval` | `capability_exposure` | 1 | 1.6% | 1 |

## 5. Star 量级与语言分布

![Stars vs Exposure](./assets/stars_vs_risk.png)

| Star 分层 | 仓库数 | 高权限能力占比 | 任一特权能力占比 |
| :--- | :---: | :---: | :---: |
| >= 30k★ | 17 | 47.1% | 64.7% |
| 15k–30k★ | 23 | 34.8% | 43.5% |
| < 15k★ | 23 | 30.4% | 56.5% |

| 仓库主语言 | 仓库数 | 高权限能力占比 | 任一特权能力占比 |
| :--- | :---: | :---: | :---: |
| TypeScript | 29 | 34.5% | 51.7% |
| Python | 25 | 40.0% | 56.0% |
| Go | 6 | 50.0% | 83.3% |
| JavaScript | 3 | 0.0% | 0.0% |

## 6. 脱敏权限暴露样本与网关防护建议

| 脱敏代号 | 语言 / Star | 能力暴露层级 | 主要能力原语 | `mcp-guard` 运行时约束建议 |
| :--- | :--- | :---: | :--- | :--- |
| **Server-A** | Go / 9,770★ | `high_privilege` | `unrestricted_shell_exec` | 启用 Bash AST 解析（`shell_ast`）+ `on_tainted: deny` 硬阻断 |
| **Server-B** | Python / 14,417★ | `high_privilege` | `unrestricted_fs_mutation` | 配置 `allowed_paths` 工作区边界与 `deny_paths`（`.env`/`~/.ssh`） |
| **Server-C** | Python / 11,132★ | `high_privilege` | `unrestricted_shell_exec` | 启用 Bash AST 解析（`shell_ast`）+ `on_tainted: deny` 硬阻断 |
| **Server-D** | Go / 17,483★ | `high_privilege` | `unrestricted_outbound_http` | 配置 `allowed_domains` 出站白名单与跨轮值溯源 `taint_mode: provenance` |
| **Server-E** | TypeScript / 37,367★ | `high_privilege` | `shell_true_spawn` | 强制禁用 `shell=True` 并启用 `shell_ast.allowed_commands` 白名单 |

## 7. 复现方法

```bash
cd py
uv run python -m ecosystem.crawl_top_mcp --limit 65
uv run python -m ecosystem.generate_report
```
