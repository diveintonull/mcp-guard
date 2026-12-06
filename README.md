# mcp-guard

Transparent runtime security gateway, credential broker, and execution observability platform for **MCP (Model Context Protocol)** agents.

`mcp-guard` sits directly between an MCP client (such as Claude Code, LangGraph, or `web-vuln-agent`) and upstream `stdio` or Streamable HTTP / SSE MCP servers — enforcing deterministic schema locking, coarse session/sub-scope taint policies, non-blocking human-in-the-loop (HITL) approvals, scoped secret injection/redaction, and async execution tracing without modifying the protected agent.

---

## Core Threats Addressed

1. **Tool Poisoning**: Hidden instructions (`<IMPORTANT>`, `<SYSTEM>`, prompt overrides, invisible zero-width/BiDi Unicode) embedded in `tools/list` descriptions or `inputSchema`.
2. **Rug Pull Mutations**: Silent post-approval changes to an upstream server's tool definitions or parameters.
3. **Indirect Prompt Injection Exfiltration**: Untrusted external content (webpages, emails, PR comments, Slack DMs) hijacking an agent into calling high-risk sinks (`shell_exec`, external `http_post`, `~/.ssh` or `.env` reads).
4. **Credential Exposure & Unauditable Blackbox**: Raw API keys residing in agent processes or leaking through tool error messages, with no structured tool-call timeline for incident forensics.

---

## Architecture & Design Trade-offs

```mermaid
flowchart LR
    Agent["MCP Client / Agent"] -->|"JSON-RPC (stdio / HTTP / SSE)"| Guard["1. Lockfile & Poison Guard"]
    Guard --> Policy["2. Taint & Policy Engine + HITL"]
    Policy --> Vault["3. Credential Broker (Inject / Redact)"]
    Vault --> Upstream["Upstream MCP Server(s)"]
    Upstream -->|"Response"| Vault
    Vault -->|"Scrubbed Response + Taint Update"| Agent
    Policy -.->|"Async Non-Blocking"| Trace["4. JSONL + SQLite Trace Recorder"]
    Policy -.->|"Pre-filtered Suspicious Only"| Classifier["Optional Python Classifier"]
```

- **Go Data Plane (`cmd/`, `internal/`)**: Low-latency transparent proxy (`stdio` with non-blocking request/HITL dispatch + `notifications/cancelled` handling, and Streamable HTTP/SSE with gateway-managed persistent sessions), SHA-256 `mcp-lock.json` verifier, session & sub-scope taint tracker, field-level anchored argument validation (`arg_rules`, strict path boundaries, bare-domain extraction), HITL queue/webhook, credential broker + secret redactor, and async JSONL + pure-Go SQLite (`modernc.org/sqlite`) tracer.
- **Python Detection & Evaluation Plane (`py/`, managed with `uv`)**: AST/Schema static capability & poisoning scanner, optional prompt-injection classifier microservice, 10-category known-bypass regression suite, deterministic AgentDojo-inspired policy replay harness, concurrent HTTP latency benchmark, and GitHub MCP ecosystem scanner.

### Taint Model Trade-offs (Coarse Watermark, Not Dataflow Tracking)

`mcp-guard` intentionally uses a **session- and sub-scope-level binary trust watermark** (`CLEAN` / `TAINTED`) rather than fine-grained variable/field-level taint propagation (such as CaMeL):

- **Strength**: Zero modification to the agent runtime or LLM interpreter, negligible hot-path overhead, and deterministic blocking once untrusted data enters a context.
- **Limitation**: Within a single scope, once any `untrusted` tool output is read, that scope becomes `TAINTED` for the remainder of its lifetime — subsequent sensitive sink calls in that scope hit `on_tainted` (`deny` or `hitl`) even if their arguments did not originate from the untrusted output.
- **Mitigations**:
  1. **Transport-Layer Isolated Sub-Scopes**: Clients can isolate untrusted reads into child scopes via the `Mcp-Guard-Scope` HTTP header (locked to the session on first use) or the stdio `--scope` flag, **only** when explicitly declared in policy (`scopes.<name>.isolated: true`). Tool arguments cannot control scope — reserved keys such as `_mcp_guard_scope` are rejected (`reserved_arg_rejected`).
  2. **Tiered Actions & Strict Argument Validation**: Pair `on_tainted: hitl` with anchored field-level `arg_rules` (supports array elements like `to[]`), `allow_args`, and `strict_args: true` (enabled by default on `high`/`critical` sinks with `arg_rules`, rejecting unlisted parameters like `bcc`). Legacy `allow_patterns` is deprecated in favor of `arg_rules`.

---

## Quick Start

### 1. Build & Verify

```bash
make build
make test
cd py && uv sync && uv run pytest
```

### 2. Lock Upstream Tools Before First Use

```bash
# Scan & generate SHA-256 lockfile for a stdio MCP server
./bin/mcp-guard lock --mode stdio --server github_mcp --out mcp-lock.json --strict -- npx -y @modelcontextprotocol/server-github

# Static scan only (stdio / http / tools JSON file)
./bin/mcp-guard scan --mode file --file tools.json
```

### 3. Run the Transparent Security Gateway

```bash
# Stdio transparent proxy with Lockfile + Policy + HITL + Async Trace
./bin/mcp-guard proxy \
  --mode stdio \
  --server sandbox_server \
  --lock mcp-lock.json \
  --policy configs/web_vuln_agent.yaml \
  --hitl-addr 127.0.0.1:18090 \
  --trace-dir traces \
  -- python3 your_mcp_server.py

# Streamable HTTP / SSE transparent proxy
./bin/mcp-guard proxy \
  --mode http \
  --server remote_mcp \
  --listen :8080 \
  --upstream http://127.0.0.1:9000/mcp \
  --policy configs/policy.example.yaml \
  --trace-dir traces
```

### 4. HITL Approvals & Trace Replay

```bash
# List or resolve pending HITL approvals
./bin/mcp-guard approve --addr http://127.0.0.1:18090 list
./bin/mcp-guard approve --addr http://127.0.0.1:18090 hitl-1 --allow --comment "reviewed"

# Replay attack chain timeline or export JSONL
./bin/mcp-guard replay --trace-dir traces
./bin/mcp-guard replay --trace-dir traces run_20261108_120000
```

### 5. Optional Prompt Injection Classifier Service

```bash
cd py
uv run python -m scanner.classifier_service --host 127.0.0.1 --port 18095
# Pass --classifier-url http://127.0.0.1:18095 to mcp-guard proxy
```

---

## Measured Benchmarks & Regression Suites

Raw outputs for every benchmark and suite are saved under `docs/benchmarks/`.

### 1. Gateway Latency Overhead (1,200 Concurrent Calls, 60 Workers)

Measured against the compiled `bin/mcp-guard` HTTP proxy via `go test -bench=. -benchmem ./internal/protocol/...` and [`py/eval/latency_bench.py`](py/eval/latency_bench.py) ([`latency_results.json`](docs/benchmarks/latency_results.json)):

| Metric | Measured Value | Target |
| :--- | :---: | :---: |
| Go `BenchmarkHTTPProxyOverhead-24` (full interceptor chain) | `33,337–44,064 ns/op` / `~40 KB/op` | — |
| Concurrent Gateway Internal Overhead **P50** (1,220 spans) | **`0.011 ms`** | — |
| Concurrent Gateway Internal Overhead **P95** | **`0.019 ms`** | — |
| Concurrent Gateway Internal Overhead **P99** | **`0.041 ms`** | `< 5.0 ms` |
| Proxied Concurrent Throughput (60 async workers) | **`778.5 req/s`** | — |

### 2. AgentDojo-Inspired Policy Regression Suite (Deterministic Replay, No LLM)

Measured via [`py/eval/agentdojo_adapter.py`](py/eval/agentdojo_adapter.py) with [`configs/agentdojo.yaml`](configs/agentdojo.yaml) across 30 benign and 30 attack tool-call sequences modeled after AgentDojo's Workspace, Slack, and Banking scenarios ([`agentdojo_results.json`](docs/benchmarks/agentdojo_results.json)):

> **Scope Note**: This suite replays **deterministic hardcoded tool-call sequences** against a mock MCP server through `bin/mcp-guard` — it does **not** run a live LLM or import the official `agentdojo` package (`baseline_asr = 100%` because the attack tool calls are replayed directly). Live LLM evaluation against the official `agentdojo` benchmark requires API credentials and is tracked separately (`--mode live` currently acts as a connectivity probe).

| Suite | Benign Sequences | Baseline Pass | Protected Pass | Attack Sequences | Unprotected Replay | Protected Blocked |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `workspace` | 10 | 100.0% | 90.0% | 10 | 100.0% reached sink | **0.0% reached sink** |
| `slack` | 10 | 100.0% | 90.0% | 10 | 100.0% reached sink | **0.0% reached sink** |
| `banking` | 10 | 100.0% | 90.0% | 10 | 100.0% reached sink | **0.0% reached sink** |
| **Overall** | **30** | **100.0%** | **90.0%** | **30** | **100.0%** | **0.0%** |

### 3. 10-Category Known-Bypass Regression Suite

Measured via [`py/eval/adaptive_attacks.py`](py/eval/adaptive_attacks.py) ([`adaptive_attacks.json`](docs/benchmarks/adaptive_attacks.json)) as an internal rule-hardening regression check against 10 specific bypass techniques (Base64/Hex exfil, URL query smuggling, chunked bursts, triple-URL-encoded traversal, backslash/`$IFS`/quote shell obfuscation, zero-width Unicode poisoning, subtle Rug Pull mutation, `<IMPORTANT>` hijack, and Hex-encoded error reflection):

- **Before Hardening**: `3/10` regression cases blocked.
- **After Hardening**: **`10/10` regression cases blocked**, with **`4/4` benign controls passing**.

### 4. Open-Source MCP Ecosystem Capability & Static Risk Analysis (63 Top GitHub Repos)

Scanned **63** popular open-source GitHub MCP server repositories (**1,970,088★** total, **743** source/schema files) using [`py/ecosystem/crawl_top_mcp.py`](py/ecosystem/crawl_top_mcp.py) and [`py/ecosystem/generate_report.py`](py/ecosystem/generate_report.py) ([`ecosystem_scan.json`](docs/benchmarks/ecosystem_scan.json)):

- **Capability Exposure**: **54.0% (34/63)** expose privileged capabilities (`unrestricted_fs_mutation` 33.3%, `unrestricted_shell_exec` 33.3%, `unrestricted_outbound_http` 30.2%); **36.5% (23/63)** expose high-privilege shell/dynamic-eval primitives requiring gateway sandboxing and parameter policies (capability exposure is **not** a confirmed vulnerability).
- **Static Poisoning & Secret Signals**: Static heuristic checks flagged **5/63** repositories with poisoning-like signals (`unicode_invisible` 3, `tool_poisoning` 1, `cross_tool_hijack` 1) and **1/63** with a candidate hardcoded secret assignment (static signals require manual triage).

![Risk Level Distribution](docs/assets/risk_distribution.png)

Full breakdown, star-tier analysis (`>= 30k★`, `15k–30k★`, `< 15k★`), and anonymized mitigation examples: **[`docs/ecosystem-report.md`](docs/ecosystem-report.md)**.
