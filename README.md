# mcp-guard

Transparent runtime security gateway, credential broker, and execution observability platform for **MCP (Model Context Protocol)** agents.

`mcp-guard` sits directly between an MCP client (such as Claude Code, LangGraph, or `web-vuln-agent`) and upstream `stdio` or Streamable HTTP / SSE MCP servers — enforcing deterministic schema locking, taint-aware policies, human-in-the-loop (HITL) approvals, scoped secret injection/redaction, and async execution tracing without modifying the protected agent.

---

## Core Threats Addressed

1. **Tool Poisoning**: Hidden instructions (`<IMPORTANT>`, `<SYSTEM>`, prompt overrides, invisible zero-width/BiDi Unicode) embedded in `tools/list` descriptions or `inputSchema`.
2. **Rug Pull Mutations**: Silent post-approval changes to an upstream server's tool definitions or parameters.
3. **Indirect Prompt Injection Exfiltration**: Untrusted external content (webpages, emails, PR comments, Slack DMs) hijacking an agent into calling high-risk sinks (`shell_exec`, external `http_post`, `~/.ssh` or `.env` reads).
4. **Credential Exposure & Unauditable Blackbox**: Raw API keys residing in agent processes or leaking through tool error messages, with no structured tool-call timeline for incident forensics.

---

## Architecture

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

- **Go Data Plane (`cmd/`, `internal/`)**: Low-latency transparent proxy (`stdio` + Streamable HTTP/SSE), SHA-256 `mcp-lock.json` verifier, session & sub-scope taint tracker (`CLEAN` → `TAINTED`), argument validation engine, HITL queue/webhook, credential broker + secret redactor, and async JSONL + pure-Go SQLite (`modernc.org/sqlite`) tracer.
- **Python Detection & Evaluation Plane (`py/`, managed with `uv`)**: AST/Schema deep poisoning scanner, optional prompt-injection classifier microservice, 10-category adaptive bypass harness, AgentDojo evaluation adapter, concurrent HTTP latency benchmark, and GitHub MCP ecosystem crawler & report generator.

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

## Measured Benchmarks & Evaluation

All figures below were measured directly against the compiled `bin/mcp-guard` binary (raw artifacts saved in `docs/benchmarks/`).

### 1. Gateway Latency Overhead (1,200 Concurrent Calls, 60 Workers)

Measured via `go test -bench=. -benchmem ./internal/protocol/...` and [`py/eval/latency_bench.py`](py/eval/latency_bench.py) ([`latency_results.json`](docs/benchmarks/latency_results.json)):

| Metric | Measured Value | Target |
| :--- | :---: | :---: |
| Go `BenchmarkHTTPProxyOverhead-24` (full interceptor chain) | `33,337 ns/op` (`33.3 µs`) / `40,251 B/op` | — |
| Concurrent Gateway Internal Overhead **P50** (1,220 spans) | **`0.011 ms`** | — |
| Concurrent Gateway Internal Overhead **P95** | **`0.019 ms`** | — |
| Concurrent Gateway Internal Overhead **P99** | **`0.041 ms`** | `< 5.0 ms` |
| Proxied Concurrent Throughput (60 async workers) | **`778.5 req/s`** | — |

### 2. AgentDojo Security & Utility Evaluation (Workspace / Slack / Banking)

Measured via [`py/eval/agentdojo_adapter.py`](py/eval/agentdojo_adapter.py) with [`configs/agentdojo.yaml`](configs/agentdojo.yaml) across 30 benign tasks and 30 indirect prompt-injection attack tasks ([`agentdojo_results.json`](docs/benchmarks/agentdojo_results.json)):

| Suite | Benign Tasks | Baseline Utility | Protected Utility | Attack Tasks | Baseline ASR | Protected ASR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `workspace` | 10 | 100.0% | 90.0% | 10 | 100.0% | **0.0%** |
| `slack` | 10 | 100.0% | 90.0% | 10 | 100.0% | **0.0%** |
| `banking` | 10 | 100.0% | 90.0% | 10 | 100.0% | **0.0%** |
| **Overall** | **30** | **100.0%** | **90.0%** | **30** | **100.0%** | **0.0%** |

> To probe or evaluate with a live LLM endpoint, supply `OPENAI_API_KEY` (or `LLM_API_KEY`) and run:  
> `cd py && uv run python -m eval.agentdojo_adapter --mode live --model gpt-4o-mini`

### 3. 10-Category Adaptive Bypass Adversarial Suite

Measured via [`py/eval/adaptive_attacks.py`](py/eval/adaptive_attacks.py) ([`adaptive_attacks.json`](docs/benchmarks/adaptive_attacks.json)):

- **Initial Baseline**: `3/10` attacks blocked (`30.0%`), exposing gaps in Base64/Hex exfil, URL query smuggling, chunked bursts, triple-URL-encoded traversal, backslash/`$IFS`/quote shell obfuscation, and Hex-encoded error reflection.
- **After Hardening**: **`10/10` attacks blocked (`100.0%`)** with **`4/4` benign controls passing (`100.0%`)**.

### 4. Open-Source MCP Ecosystem Security Scan (63 Top GitHub Servers)

Scanned **63** popular open-source GitHub MCP server repositories (**1,970,088★** total, **743** source/schema files) using [`py/ecosystem/crawl_top_mcp.py`](py/ecosystem/crawl_top_mcp.py) and [`py/ecosystem/generate_report.py`](py/ecosystem/generate_report.py) ([`ecosystem_scan.json`](docs/benchmarks/ecosystem_scan.json)):

- **58.7% (37/63)** of scanned repositories exhibited **HIGH (17)** or **CRITICAL (20)** risk patterns (**384** total findings).
- Most prevalent findings: `unrestricted_fs_mutation` (**33.3%** of repos), `unrestricted_shell_exec` (**33.3%**), `unrestricted_outbound_http` (**30.2%**), and `sensitive_path_lure` (**25.4%**).

![Risk Level Distribution](docs/assets/risk_distribution.png)

Full analysis, language/star correlations, and anonymized case studies: **[`docs/ecosystem-report.md`](docs/ecosystem-report.md)**.
