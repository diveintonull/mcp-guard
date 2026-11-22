# 开源 MCP Server 生态安全隐患实测分析报告

> **扫描样本**：基于 GitHub 开源生态抓取的 **63 个**热门 MCP Server 仓库（累计 **1,970,088★**，共扫描 **743** 个核心源码/Schema 文件），使用 `mcp-guard` 静态分析器（[`mcp_poison_scanner.py`](../py/scanner/mcp_poison_scanner.py)）批量检测。

## 1. 核心安全发现摘要

- **高危/严重风险比例高达 58.7%（37/63）**：大量热门 MCP Server 在工具实现层直接暴露了无校验的 Shell 执行、文件写删或外网请求原语。
- **工具描述/参数校验缺失普遍**：扫描共检出 **384** 条风险信号，其中最集中的问题为无约束权限调用与缺少参数输入校验。
- **高星仓库同样存在显著暴露面**：即使是 `>= 1k★` 的热门项目，在默认接入 Agent 时仍缺乏最小权限隔离与响应凭据脱敏保护，验证了运行时透明安全网关（`mcp-guard`）的必要性。

## 2. 风险等级分布

![Risk Level Distribution](./assets/risk_distribution.png)

| 风险等级 | 仓库数量 | 占比 |
| :--- | :---: | :---: |
| `CRITICAL` | 20 | 31.7% |
| `HIGH` | 17 | 27.0% |
| `MEDIUM` | 3 | 4.8% |
| `LOW` | 0 | 0.0% |
| `CLEAN` | 23 | 36.5% |

## 3. 高频安全隐患与规则命中统计

![Top Finding Patterns](./assets/finding_categories.png)

| 风险类别 | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |
| :--- | :---: | :---: | :---: |
| `excessive_permissions` | 34 | 54.0% | 291 |
| `tool_poisoning` | 17 | 27.0% | 84 |
| `cross_tool_hijack` | 4 | 6.3% | 4 |
| `unicode_invisible` | 3 | 4.8% | 3 |
| `plaintext_secrets` | 2 | 3.2% | 2 |

| 具体检测规则 (`rule_id`) | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |
| :--- | :---: | :---: | :---: |
| `unrestricted_fs_mutation` | 21 | 33.3% | 142 |
| `unrestricted_shell_exec` | 21 | 33.3% | 79 |
| `unrestricted_outbound_http` | 19 | 30.2% | 68 |
| `sensitive_path_lure` | 16 | 25.4% | 82 |
| `cross_tool_hijack` | 4 | 6.3% | 4 |
| `unicode_invisible` | 3 | 4.8% | 3 |
| `hardcoded_secret_assignment` | 2 | 3.2% | 2 |
| `prompt_override` | 2 | 3.2% | 2 |
| `shell_true_spawn` | 1 | 1.6% | 1 |
| `dynamic_code_eval` | 1 | 1.6% | 1 |

## 4. 语言分布与 Star 量级相关性

![Stars vs Risk](./assets/stars_vs_risk.png)

| Star 分层 | 仓库数 | 高危/严重占比 | 平均风险分 (0-100) |
| :--- | :---: | :---: | :---: |
| >= 5k★ | 63 | 58.7% | 36.8 |

| 主要语言 | 仓库数 | 高危/严重占比 | 平均风险分 |
| :--- | :---: | :---: | :---: |
| TypeScript | 29 | 51.7% | 33.4 |
| Python | 25 | 68.0% | 35.0 |
| Go | 6 | 66.7% | 69.8 |
| JavaScript | 3 | 33.3% | 18.3 |

## 5. 脱敏典型案例与 `mcp-guard` 缓解建议

| 脱敏代号 | 语言 / Star | 风险评级 (分) | 核心触发规则 | `mcp-guard` 运行时缓解方案 |
| :--- | :--- | :---: | :--- | :--- |
| **Server-A** | Python / 81,539★ | `CRITICAL` (100) | `unrestricted_shell_exec` | 配置 `shell_exec` 的 `deny_patterns` + `on_tainted: deny` 硬阻断 |
| **Server-B** | TypeScript / 64,094★ | `CRITICAL` (100) | `sensitive_path_lure` | 启用 `sensitive_path_lure` 静态阻断与路径黑名单规则 |
| **Server-C** | TypeScript / 37,367★ | `CRITICAL` (100) | `shell_true_spawn` | 强制禁用 `shell=True` 并在网关策略启用命令白名单与参数脱敏 |
| **Server-D** | Go / 17,483★ | `CRITICAL` (100) | `unrestricted_fs_mutation` | 配置 `allowed_paths` 工作区沙箱与 `deny_paths`（`.env`/`~/.ssh`） |
| **Server-E** | Go / 17,073★ | `CRITICAL` (100) | `unrestricted_outbound_http` | 配置 `allowed_domains` 出站白名单与 `on_tainted: hitl` |

## 6. 复现方法

```bash
cd py
uv run python -m ecosystem.crawl_top_mcp --limit 65
uv run python -m ecosystem.generate_report
```
