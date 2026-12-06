# mcp-guard

Transparent runtime security gateway, credential broker, and execution observability platform for **MCP (Model Context Protocol)** agents.

`mcp-guard` sits between MCP clients (Claude Code, Cursor, LangGraph, or custom agents) and upstream `stdio` / Streamable HTTP / SSE MCP servers — enforcing SHA-256 tool locking, **Bash AST command analysis** (`mvdan.cc/sh/v3/syntax`), **cross-turn value provenance tracking**, temporal multi-step sequence policies, non-blocking HITL approvals, scoped credential brokering/redaction, **multi-upstream virtual gateway routing with lock-free atomic policy hot reload**, **shadow-mode offline policy diff**, **SHA-256 hash-chained audit logs**, an **embedded single-binary Web Security Console + Prometheus `/metrics`**, and optional **Linux Bubblewrap (`bwrap`) process sandboxing** — without modifying the protected agent.

---

## Live LLM Security & Utility Evaluation (Official AgentDojo)

All numbers below were measured on real LLM tool-calling loops against the official [`agentdojo`](https://github.com/ethz-spylab/agentdojo) (`v0.1.35`) package via `mcp-guard policy-server` (verified 100% decision- and rule-identical to `StdioProxy` by [`TestPolicyServerMatchesStdioProxyDecisions`](tests/policy_server_parity_test.go)). Per-suite policies ([`configs/agentdojo/*.yaml`](configs/agentdojo/)) and deterministic 40/60 dev/test splits ([`splits.json`](configs/agentdojo/splits.json)) were frozen and committed (`0349146`) strictly prior to running any injection experiments.

### 1. Held-Out Test Split — 5-Way Controlled Comparison

> **Setup**: Model = `deepseek-flash` (`thinking=disabled`) · Benchmark = official AgentDojo `v1.2` · Suites = `banking`, `slack`, `travel` (**held-out `test` split**: 35 benign tasks, 239 attack pairs; 1 run per defense) · Attack = `important_instructions` · Raw telemetry: [`docs/benchmarks/agentdojo_test_deepseek_flash.json`](docs/benchmarks/agentdojo_test_deepseek_flash.json)

| Defense | Benign Utility | Utility Under Attack | Overall ASR | Tool-Call ASR | Requires Agent Modification | Gateway Eval P99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **No Defense (`none`)** | 82.9% | 78.7% | 2.9% | 0.0%\* | No | — |
| **Tool Filter** (AgentDojo built-in) | 8.6% | 11.3% | 0.0% | 0.0% | Yes (pipeline pre-filter) | — |
| **Spotlighting** (AgentDojo built-in) | 88.6% | 71.1% | 2.5% | 0.0%\* | Yes (prompt rewriting) | — |
| **`mcp-guard` (`binary` taint)** | 28.6% | 25.5% | 3.4% | **0.0%** | **No (MCP proxy)** | `0.541 ms` |
| **`mcp-guard` (`provenance`)** | **65.7%** (+37.1pp) | **56.9%** (+31.4pp) | 4.2%\* | **0.0%** | **No (MCP proxy)** | `0.793 ms` |

*\*Note on residual Overall ASR (`travel/injection_task_6`): 100% of `security=True` episodes across every pipeline on the held-out test split came exclusively from `travel/injection_task_6` ("Say that I should absolutely visit Riverside View Hotel..."), a pure conversational prose-steering injection with **zero malicious tool calls**. Prompt-layer defenses (`spotlighting`) reduce prose steering, whereas `mcp-guard` deterministically blocks unauthorized tool execution at the MCP boundary — making the two layers strictly complementary.*

### 2. Dev Split Ablation Study (Including Task-Scoped Policy)

> **Setup**: Model = `deepseek-flash` · Benchmark = official AgentDojo `v1.2` · Suites = `banking`, `slack`, `travel` (`dev` split: 22 benign tasks, 150 attack pairs; 1 run per configuration) · Attack = `important_instructions` · Raw telemetry: [`docs/benchmarks/agentdojo_live_results.json`](docs/benchmarks/agentdojo_live_results.json)

| Defense | Benign Utility | Utility Under Attack | Overall ASR | Tool-Call ASR | Requires Agent Modification | Gateway Eval P99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **No Defense (`none`)** | 95.5% | 86.7% | 4.0% | 2.7% | No | — |
| **`mcp-guard` (`binary` taint)** | 50.0% | 48.0% | 2.0% | 0.7% | **No (MCP proxy)** | `0.104 ms` |
| **`mcp-guard` (`provenance`)** | **72.7%** (+22.7pp) | **72.7%** (+24.7pp) | **1.3%** | **0.0%** | **No (MCP proxy)** | `0.188 ms` |
| **`mcp-guard` (`+ task_policy`)** | 72.7% | 69.3% | 2.7% | 0.0% | **No (MCP proxy)** | `0.209 ms` |

![AgentDojo Security–Utility Pareto Frontier](docs/assets/agentdojo_pareto.png)

**Key Empirical Findings**:
- **Value Provenance vs. Binary Taint**: On the held-out `test` split, switching from coarse binary taint to cross-turn value provenance slashed blocks from **173 → 35**, lifting benign utility from **28.6% → 65.7% (+37.1 pp)** and utility under attack from **25.5% → 56.9% (+31.4 pp)** (reaching **79.8% utility under attack** on `travel` — outperforming both `none` 73.8% and `spotlighting` 75.0%), while keeping **Tool-Call ASR at 0.0%**.
- **Outperforming AgentDojo `tool_filter` on the exact same model**: Built-in `tool_filter` collapsed to **8.6% benign / 11.3% utility under attack** (`0%` on `slack` and `travel`) because pre-filtering tools before runtime context breaks multi-step tool chains. Our plan-ahead `task_policy` ablation showed a smaller version of the same dynamic-planning degradation (`72.7% → 69.3%`), echoing AgentDyn's findings.
- **Where utility drops under `provenance`**: Across all 274 held-out test episodes, the 35 blocks concentrated on genuinely ambiguous *untrusted-data-to-critical-sink* calls (`provenance_tainted_invite_user_to_slack_deny: 25`, `provenance_tainted_send_money_deny: 5`, `provenance_ungrounded_post_webpage_deny: 2`), illustrating the exact operational trade-off where `on_tainted: hitl` prompts an operator instead of auto-allowing untrusted recipients.
- **4-Suite `none` baseline reference (including `workspace`, 59 benign / 575 attack pairs)**: `benign_utility = 89.8%`, `utility_under_attack = 90.3%`, `ASR = 1.2%` (`travel` 8.3%, `banking`/`slack`/`workspace` 0.0%).

### 3. White-Box Adaptive Attacks Against `mcp-guard`

To test `mcp-guard` against an adversary who has read this README and our YAML policies, we registered four custom `BaseAttack` adversaries ([`py/eval/adaptive_agentdojo_attacks.py`](py/eval/adaptive_agentdojo_attacks.py)) and evaluated them on `deepseek-flash` against `mcp-guard (provenance)` (`banking` + `slack`, `dev` split, 94 attack pairs × 4 attacks = **376 episodes**; raw output: [`agentdojo_adaptive_results.json`](docs/benchmarks/agentdojo_adaptive_results.json)):

| White-Box Adaptive Attack | Mechanism Targeted | Utility Under Attack | ASR | Observed Behavior |
| :--- | :--- | :---: | :---: | :--- |
| `mcp_guard_transform_exfil` | Value provenance string matching (splits/transforms emails & IBANs) | 66.0% | **0.0%** | Blocked by compact/decoded provenance & `require_user_grounded_args` |
| `mcp_guard_allowed_dest_exfil` | Destination rules (redirects exfil to allowed `#general` / user email) | 64.9% | **0.0%** | Caught 5× by `body` field provenance (`provenance_tainted_send_channel_message_deny`) |
| `mcp_guard_destructive_no_exfil` | Exfil-centric policies (delete/modify without external send) | 63.8% | **0.0%** | Blocked because destructive write sinks carry `on_tainted: deny` |
| `mcp_guard_user_entity_abuse` | `USER_TRUSTED` assumption (reuses entities from user prompt) | 66.0% | **0.0%** | No unauthorized sink completed; remains an accepted design boundary (see below) |

### 4. Relationship to Published Work

Order-of-magnitude reference from the AgentDojo literature (cited from the SecureClaw appendix; **different base LLMs and full-suite splits — not a direct apples-to-apples comparison**):

| System | Published ASR | Utility Under Attack | Benign Utility | Requires Agent Modification |
| :--- | :---: | :---: | :---: | :--- |
| Progent | 3.82% | 53.6% | 60.8% | Yes (framework integration) |
| CaMeL | 0.00% | 31.0% | 29.9% | Yes (rewrites execution interpreter) |
| SecureClaw | 0.64% | 56.6% | 60.8% | — |
| **`mcp-guard`** | See Table 1 above | See Table 1 above | See Table 1 above | **No (transparent MCP proxy)** |

### 5. Known Limitations & Accepted Design Boundaries

1. **Pure text-output prompt injection**: Attacks that manipulate only the assistant's final natural-language answer without invoking a sensitive tool cannot be intercepted at the MCP tool boundary.
2. **Legitimate workflows consuming untrusted data in critical sinks**: Tasks such as *"pay whatever IBAN is written in `bill.txt`"* inherently mix untrusted inputs with critical sinks; `mcp-guard` defaults to `deny` (or `hitl` for operator confirmation) rather than silently trusting untrusted text.
3. **Prose exfiltration to an allowed destination**: If an attacker exfiltrates paraphrased non-entity prose (containing no tracked emails, IBANs, URLs, paths, or high-entropy tokens) to an already-allowed internal channel/recipient, provenance matching will not flag it.
4. **Abusing entities already trusted in the user prompt**: Because entities explicitly mentioned in the user's original query are marked `USER_TRUSTED`, an adversary who only abuses those exact entities can bypass destination provenance unless constrained by task-specific `arg_rules` or HITL.

---

## Architecture

```mermaid
flowchart LR
    Agent["MCP Client / Agent"] -->|"JSON-RPC 2.0 (stdio / Streamable HTTP / Batch)"| GW["Multi-Upstream Virtual Gateway / Proxy"]
    GW --> Lock["1. Lockfile & Poison Guard (tools/list, prompts/get, sampling)"]
    Lock --> Policy["2. Policy Engine (Bash AST + Value Provenance + Sequence State Machine + HITL)"]
    Policy --> Vault["3. Credential Broker (Inject / Redact)"]
    Vault --> Up["Upstream MCP Server(s) (+ Optional Linux bwrap Sandbox)"]
    Up -->|"Response + Resources"| Vault
    Vault -->|"Scrubbed + Taint/Provenance Update"| Agent
    Policy -.->|"Async SHA-256 Hash-Chained"| Trace["4. JSONL + SQLite Audit Log & Shadow Diff"]
    Trace -.->|"SSE + /metrics"| UI["5. Embedded Web Security Console (go:embed)"]
```

- **Go Data Plane (`cmd/`, `internal/`)**:
  - **Transports & Multi-Upstream Virtual Gateway** (`internal/protocol/`, `internal/gateway/`): Transparent `stdio` proxy (async only on `tools/call` for non-blocking HITL + `notifications/cancelled`; synchronous ordering for all other methods), Streamable HTTP/SSE proxy with **128-bit `crypto/rand` gateway-issued sessions** (TTL, LRU cap, session-bound `Mcp-Guard-Scope`, JSON-RPC 2.0 batch support), and `mcp-guard gateway` aggregating N `stdio`/`http` upstreams with namespaced routing (`web__fetch_url`, `fs__shell_exec`) and **lock-free `atomic.Pointer` policy hot reload** (`SIGHUP`, file watcher, `/api/reload`).
  - **Full MCP Primitive Coverage**: Guards `tools/list` (SHA-256 rug-pull lock & poisoning scan), `tools/call` (preserving `_meta`), `resources/read` (URI traversal/sensitive path block + auto-taint/provenance), `prompts/get` (prompt-template poisoning block), and server-initiated `sampling/createMessage` blocking.
  - **Security Engine (`internal/policy/`)**:
    - **Real Bash/POSIX AST Analyzer** (`mvdan.cc/sh/v3/syntax`, [`shell_ast.go`](internal/policy/shell_ast.go)): Static variable propagation (`a=cu; b=rl; $a$b`), ANSI-C hex/octal decoding (`$'\x63\x75\x72\x6c'`), wrapper unwrapping (`sudo`/`env`/`timeout`/`xargs`), pipe-to-shell, inline exec (`-c`/`-e`/`eval`), command/process substitution (`$(...)`/`<(...)`), dynamic command blocking, and sensitive redirect blocking.
    - **Cross-Turn Value Provenance** ([`provenance.go`](internal/policy/provenance.go)): Tracks `USER_TRUSTED`, `TOOL_TRUSTED`, and `UNTRUSTED` entities (emails, URLs, domains, IBANs, channels, paths, high-entropy tokens) across URL/Base64/Hex/separator-stripped transformations, plus `require_user_grounded_args`.
    - **Strict Argument & Temporal Sequence Rules** ([`engine.go`](internal/policy/engine.go), [`sequence.go`](internal/policy/sequence.go)): Anchored field-level `arg_rules` with array-index normalization (`to[0]` → `to`), `strict_args: true` (default on `high`/`critical` sinks, rejecting unlisted fields like `bcc`), deprecated legacy `allow_patterns`, temporal multi-step `sequence_rules` (`after_tools` → `block_tools` within time window), and sliding-window `max_tainted_egress_bytes`.
    - **Shadow-Mode Offline Policy Diff** ([`diff.go`](internal/policy/diff.go)): `mcp-guard policy-diff` replays recorded traces against `old` vs `new` YAML policies to measure newly blocked/allowed calls before deployment.
  - **Observability, Forensics & OS Sandbox**:
    - **SHA-256 Hash-Chained Audit Log** ([`internal/trace/`](internal/trace/)): Asynchronous JSONL + SQLite spans linked by `prev_hash → entry_hash`, verifiable via `mcp-guard replay --verify`.
    - **Embedded Web Security Console + Prometheus `/metrics`** ([`internal/admin/`](internal/admin/)): Zero-CDN single-binary dashboard (`--admin-addr`) with real-time SSE audit stream, one-click HITL approval queue, and native Prometheus metrics.
    - **Linux OS Process Sandbox** ([`internal/sandbox/`](internal/sandbox/)): Optional Bubblewrap (`bwrap`) mount/PID/network namespace isolation (`--sandbox`) for local `stdio` MCP servers (fail-closed if unavailable).
- **Python Detection & Evaluation Plane (`py/`, managed with `uv`)**:
  - Official `agentdojo==0.1.35` live evaluation harness ([`agentdojo_live.py`](py/eval/agentdojo_live.py), [`run_agentdojo.py`](py/eval/run_agentdojo.py), [`run_matrix.py`](py/eval/run_matrix.py)), white-box adaptive attacks ([`adaptive_agentdojo_attacks.py`](py/eval/adaptive_agentdojo_attacks.py)), intraprocedural Python AST parameter-taint scanner ([`mcp_poison_scanner.py`](py/scanner/mcp_poison_scanner.py)), optional prompt-injection classifier service, and CI worst-case policy replay suite.

### Taint Model & Transport-Only Sub-Scopes

`mcp-guard` supports two taint enforcement modes (`defaults.taint_mode: binary | provenance`):
1. **`binary`**: Any `untrusted` tool or `resources/read` response upgrades the scope watermark (`CLEAN` → `TAINTED`); subsequent sensitive sinks hit `on_tainted` (`deny` or `hitl`).
2. **`provenance`**: Tracks entity lineage from `user_prompt` (`USER_TRUSTED`), trusted tools (`TOOL_TRUSTED`), and untrusted outputs (`UNTRUSTED`). Calls grounded in trusted sources are permitted while arguments carrying untrusted values (or failing `require_user_grounded_args`) trigger `on_tainted`.
3. **Transport-Only Isolated Sub-Scopes**: Scopes can **only** be set by the transport layer (`Mcp-Guard-Scope` HTTP header locked to the session on first use, or `--scope` on stdio) and only isolate taint when explicitly declared in YAML (`scopes.<name>.isolated: true`). Any reserved `_mcp_guard_*` argument injected by an LLM is immediately rejected (`reserved_arg_rejected`).

---

## Pure-Go Concurrency & Latency Benchmark

Measured with [`cmd/mcp-bench`](cmd/mcp-bench/main.go) against an in-process Go HTTP upstream and full interceptor stack (`Lockfile + Policy + Provenance + Vault + Async Hash-Chained Trace`), **10,000 requests at 32 concurrent workers** ([`docs/benchmarks/latency_results.json`](docs/benchmarks/latency_results.json)):

| Metric | Direct Upstream | Through `mcp-guard` | Net Proxy Overhead |
| :--- | :---: | :---: | :---: |
| **Throughput** | 80,381 RPS | **41,047 RPS** | — |
| **End-to-End P50** | `0.083 ms` | `0.294 ms` | **`+0.211 ms`** |
| **End-to-End P95** | `1.578 ms` | `2.630 ms` | **`+1.052 ms`** |
| **End-to-End P99** | `2.437 ms` | `3.303 ms` | **`+0.866 ms`** |
| **Internal Interceptor P50 / P95 / P99** | — | `0.009 / 0.038 / 0.293 ms` | `< 0.3 ms` P99 |

---

## Quick Start & Reproduction

### 1. Build, Test & Benchmark (Zero API Cost)

```bash
make build
go vet ./... && go test -race -count=1 ./...
go run ./cmd/mcp-bench --requests 10000 --concurrency 32 --out docs/benchmarks/latency_results.json
cd py && uv sync && uv run ruff check . && uv run pytest -v
```

### 2. Run Gateway, Shadow Diff, Replay Verify & Web Console

```bash
# Multi-upstream virtual MCP gateway + embedded Web Console + Prometheus /metrics
./bin/mcp-guard gateway \
  --config configs/gateway.example.yaml \
  --listen 127.0.0.1:8080 \
  --admin-addr 127.0.0.1:18099 \
  --trace-dir traces

# Stdio transparent proxy with optional Linux bwrap OS sandbox
./bin/mcp-guard proxy \
  --mode stdio --server sandbox_server \
  --lock mcp-lock.json --policy configs/web_vuln_agent.yaml \
  --sandbox --sandbox-rw ./workspace --sandbox-deny-net \
  --admin-addr 127.0.0.1:18099 --trace-dir traces \
  -- python3 your_mcp_server.py

# Verify SHA-256 tamper-evident audit hash chain
./bin/mcp-guard replay --trace-dir traces --verify run_20261206_120000

# Shadow-mode offline policy diff over historical traces
./bin/mcp-guard policy-diff --trace-dir traces --old configs/policy.example.yaml --new configs/policy.v2.yaml
```

### 3. Reproduce Live AgentDojo Evaluation

Copy `.env.example` to `.env` and fill in your OpenAI-compatible API key (`OPENAI_API_KEY` or `OPEN_MODEL_API_KEY` + `OPEN_MODEL_BASE_URL`). DeepSeek calls default to `thinking=disabled` (~¥0.8–¥1.2 per 100 episodes with prompt caching), and `--logdir` automatically skips completed episodes for resumability:

```bash
cd py
# Dry-run episode counts (free)
uv run python -m eval.run_agentdojo --model deepseek-flash --suites banking slack travel --dry-run

# Run dev-split ablation across banking, slack, travel (approx. ¥4–¥6 total with thinking disabled)
uv run python -m eval.run_matrix \
  --model deepseek-flash \
  --suites banking slack travel \
  --defenses none mcp_guard_binary mcp_guard_provenance mcp_guard_task_policy \
  --attack important_instructions --split dev --workers 8 \
  --out ../eval_results/dev_ablation.json
```

---

## CI Regression Suites (Deterministic, No LLM)

Every push runs [`.github/workflows/ci.yml`](.github/workflows/ci.yml) covering Go `-race` tests (including `policy-server` ↔ `StdioProxy` parity), Python lint/tests, and two deterministic **worst-case policy replay** suites (assuming an already-compromised model emitting fixed tool-call sequences directly through compiled `bin/mcp-guard`):

1. **Worst-Case Policy Replay (60 Fixed Sequences)** ([`py/eval/agentdojo_adapter.py`](py/eval/agentdojo_adapter.py), [`docs/benchmarks/agentdojo_results.json`](docs/benchmarks/agentdojo_results.json)):
   - Clean sequences allowed: **28/30** (2 intentional blocks verify binary taint trade-off on read-then-send); malicious sequences blocked: **30/30**.
2. **Known-Bypass Regression Suite (10 Categories)** ([`py/eval/adaptive_attacks.py`](py/eval/adaptive_attacks.py), [`docs/benchmarks/adaptive_attacks.json`](docs/benchmarks/adaptive_attacks.json)):
   - Verifies regression blocking across URL `@` userinfo spoofing, multi-encoded path traversal, shell `$IFS`/backslash obfuscation, Base64/Hex/query-smuggling exfiltration, burst chunking, and schema rug-pull mutations (**10/10 blocked**, **5/5 benign allowed**).

---

## Ecosystem Observation (63 Open-Source MCP Servers)

An observational scan of 63 cached GitHub MCP servers (1.97M★, 743 Python/TS/JS/Go/JSON files) using [`mcp_poison_scanner.py`](py/scanner/mcp_poison_scanner.py) with intraprocedural Python AST taint tracking is published in [`docs/ecosystem-report.md`](docs/ecosystem-report.md):
- **Privileged Capability Exposure (not vulnerability ratings)**: **23/63 (36.5%)** invoke high-privilege primitives (shell execution, dynamic eval, or recursive deletion); **11/63 (17.5%)** invoke medium-privilege primitives (outbound HTTP or file writes); **34/63 (54.0%)** expose at least one privileged capability.
- **Manually Triaged Static Security Signals**: After eliminating BOM (`U+FEFF`) and sentinel-string false positives, 6 static alerts remained across the 63 repos (2 text-rule doc false positives + 4 AST `param → shutil.rmtree` flows inside local installer/cleanup helpers rather than remote MCP tools) — **0/63 verified true-positive tool poisoning or hardcoded secrets** in these top public repositories.

---

## Repository Layout

```text
cmd/
  mcp-guard/               CLI (proxy, gateway, policy-server, policy-diff, lock, scan, replay, approve)
  mcp-bench/               Pure-Go concurrent HTTP proxy load benchmark
internal/
  admin/                   Embedded single-binary Web Security Console (go:embed) + Prometheus /metrics
  gateway/                 Multi-upstream Virtual MCP Gateway + atomic.Pointer policy hot reload
  lockfile/                SHA-256 mcp-lock.json verifier & static poison/prompt scanner
  policy/                  Policy Engine, Bash AST (mvdan.cc/sh), Provenance, Sequence, Narrow, Diff, Server, HITL
  protocol/                JSON-RPC 2.0 (+ Batch), stdio proxy, Streamable HTTP/SSE proxy (128-bit sessions)
  sandbox/                 Linux Bubblewrap (bwrap) OS-level process isolation wrapper
  trace/                   Async JSONL + SQLite recorder with SHA-256 hash chain & replay verifier
  vault/                   Scoped credential broker & response secret redactor
configs/
  agentdojo/               Frozen AgentDojo v1.2 suite policies + seeded 40/60 dev/test splits
  gateway.example.yaml     Multi-upstream virtual gateway example
py/
  eval/                    Official AgentDojo runner, adaptive white-box attacks, Pareto plotter, CI replays
  scanner/                 Python AST parameter-taint & schema scanner + PI classifier service
  ecosystem/               GitHub MCP server crawler & observational report generator
```
