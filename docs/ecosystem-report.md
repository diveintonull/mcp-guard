# 开源 MCP Server 权限暴露面与静态风险特征分析报告

> **扫描样本**：基于 GitHub 开源生态抓取的 **63 个**热门 MCP Server 仓库（累计 **1,970,088★**，共扫描 **743** 个核心源码/Schema 文件），使用 `mcp-guard` 静态分析器（[`mcp_poison_scanner.py`](../py/scanner/mcp_poison_scanner.py)）批量检测。  
> **方法论说明**：本报告严格区分**特权能力暴露面（Capability Exposure）**与**静态投毒/密钥信号（Static Signals）**。合法 MCP Server 因业务需要调用 `subprocess`、`fs` 或 `fetch` 属于高权限能力暴露（需网关沙箱与策略约束），而非已确认的安全漏洞；静态命中信号均需结合上下文人工复核。

## 1. 核心观察摘要

- **高权限能力暴露比例达 36.5%（23/63）**：大量热门 MCP Server 在实现层直接调用 Shell 执行、文件写删或外网请求原语，若直接裸连 Agent 且无网关参数校验与 Taint 约束，将面临较大的二次利用面。
- **静态投毒与密钥信号分布**：检出静态投毒类信号涉及 **5/63** 个仓库、疑似硬编码密钥信号涉及 **1/63** 个仓库（总计 **297** 条静态信号）。
- **跨 Star 量级普遍存在权限暴露**：覆盖 `>= 30k★`、`15k–30k★` 与 `< 15k★` 三档样本，表明高人气仓库同样需要运行时最小权限策略与响应凭据脱敏。

## 2. 综合静态风险等级分布

![Risk Level Distribution](./assets/risk_distribution.png)

| 风险等级 | 仓库数量 | 占比 |
| :--- | :---: | :---: |
| `CRITICAL` | 17 | 27.0% |
| `HIGH` | 16 | 25.4% |
| `MEDIUM` | 4 | 6.3% |
| `LOW` | 0 | 0.0% |
| `CLEAN` | 26 | 41.3% |

## 3. 高频安全隐患与规则命中统计

![Top Finding Patterns](./assets/finding_categories.png)

| 风险类别 | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |
| :--- | :---: | :---: | :---: |
| `capability_exposure` | 34 | 54.0% | 291 |
| `unicode_invisible` | 3 | 4.8% | 3 |
| `tool_poisoning` | 1 | 1.6% | 1 |
| `cross_tool_hijack` | 1 | 1.6% | 1 |
| `plaintext_secrets` | 1 | 1.6% | 1 |

| 具体检测规则 (`rule_id`) | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |
| :--- | :---: | :---: | :---: |
| `unrestricted_fs_mutation` | 21 | 33.3% | 142 |
| `unrestricted_shell_exec` | 21 | 33.3% | 79 |
| `unrestricted_outbound_http` | 19 | 30.2% | 68 |
| `unicode_invisible` | 3 | 4.8% | 3 |
| `sensitive_path_lure` | 1 | 1.6% | 1 |
| `shell_true_spawn` | 1 | 1.6% | 1 |
| `cross_tool_hijack` | 1 | 1.6% | 1 |
| `hardcoded_secret_assignment` | 1 | 1.6% | 1 |
| `dynamic_code_eval` | 1 | 1.6% | 1 |

## 4. 语言分布与 Star 量级相关性

![Stars vs Risk](./assets/stars_vs_risk.png)

| Star 分层 | 仓库数 | 高危/严重占比 | 平均风险分 (0-100) |
| :--- | :---: | :---: | :---: |
| >= 30k★ | 17 | 64.7% | 44.3 |
| 15k–30k★ | 23 | 52.2% | 23.7 |
| < 15k★ | 23 | 43.5% | 30.6 |

| 主要语言 | 仓库数 | 高危/严重占比 | 平均风险分 |
| :--- | :---: | :---: | :---: |
| TypeScript | 29 | 48.3% | 27.7 |
| Python | 25 | 56.0% | 30.2 |
| Go | 6 | 66.7% | 69.8 |
| JavaScript | 3 | 33.3% | 8.3 |

## 5. 脱敏典型案例与 `mcp-guard` 缓解建议

| 脱敏代号 | 语言 / Star | 风险评级 (分) | 核心触发规则 | `mcp-guard` 运行时缓解方案 |
| :--- | :--- | :---: | :--- | :--- |
| **Server-A** | Python / 81,539★ | `CRITICAL` (100) | `unrestricted_shell_exec` | 配置 `shell_exec` 的 `deny_patterns` + `on_tainted: deny` 硬阻断 |
| **Server-B** | TypeScript / 37,367★ | `CRITICAL` (100) | `shell_true_spawn` | 强制禁用 `shell=True` 并在网关策略启用命令白名单与参数脱敏 |
| **Server-C** | Go / 17,483★ | `CRITICAL` (100) | `unrestricted_fs_mutation` | 配置 `allowed_paths` 工作区沙箱与 `deny_paths`（`.env`/`~/.ssh`） |
| **Server-D** | Go / 17,073★ | `CRITICAL` (100) | `unrestricted_outbound_http` | 配置 `allowed_domains` 出站白名单与 `on_tainted: hitl` |
| **Server-E** | Python / 14,417★ | `CRITICAL` (100) | `unrestricted_shell_exec` | 配置 `shell_exec` 的 `deny_patterns` + `on_tainted: deny` 硬阻断 |

## 6. 复现方法

```bash
cd py
uv run python -m ecosystem.crawl_top_mcp --limit 65
uv run python -m ecosystem.generate_report
```
