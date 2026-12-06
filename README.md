# mcp-guard

Runtime security gateway and value-provenance policy engine for **MCP (Model Context Protocol)** agents.

`mcp-guard` mediates `stdio` and Streamable HTTP/SSE JSON-RPC traffic between MCP clients and upstream tool servers. Its core technical focus is **cross-turn value provenance** — tracking whether sensitive arguments originate from untrusted tool outputs vs. trusted user/tool sources — combined with deterministic tool-layer controls (SHA-256 tool locking, Bash AST command analysis, strict argument schemas, temporal sequences, credential redaction, and tamper-evident audit logging) and reproducible AgentDojo evaluation.

---

## Deployment Boundary: Transparent Proxy vs. Prompt-Grounded Provenance

Because standard MCP messages do **not** carry the user's original prompt, `mcp-guard` has two explicit operating boundaries:

1. **Zero-modification MCP proxy (`stdio` / `http` / multi-upstream `gateway`)**:
   - Enforces SHA-256 tool-definition locking (`tools/list`), `resources/read` & `prompts/get` guards, `sampling/createMessage` blocking, `strict_args` / `arg_rules` / path checks, Bash AST analysis (`mvdan.cc/sh/v3/syntax`), credential brokering/redaction, binary session taint, temporal `sequence_rules`, **and negative provenance** (tracking entities returned by `untrusted` tools and blocking them when forwarded to sensitive sinks).
2. **Positive user-prompt grounding (`require_user_grounded_args`)**:
   - Verifying that a sink parameter (e.g. an IBAN or recipient) appears in the user's original prompt requires registering `user_prompt` via `mcp-guard policy-server` (`POST /v1/session`).
   - Our official AgentDojo `provenance` benchmarks below ran through `policy-server` (not over the MCP transport layer); Go engine decision/rule parity between `policy-server` and `StdioProxy` is verified by [`TestPolicyServerMatchesStdioProxyDecisions`](tests/policy_server_parity_test.go).
   - If a policy enables `require_user_grounded_args` in pure MCP proxy/gateway mode without a `user_prompt` channel, `mcp-guard` logs a startup warning and **fails closed** (denying ungrounded values unless produced by a `trust_level: trusted` tool in the same session).

---

## Live LLM Evaluation (Official AgentDojo)

All runs below use the official [`agentdojo`](https://github.com/ethz-spylab/agentdojo) (`v0.1.35`, benchmark `v1.2`) package against `mcp-guard policy-server`. Per-suite policies ([`configs/agentdojo/*.yaml`](configs/agentdojo/)) and deterministic 40/60 dev/test splits ([`splits.json`](configs/agentdojo/splits.json)) were frozen and committed (`0349146`) before running injection experiments.

> **Important Limitation — Security Gain Not Measurable on `deepseek-flash`**:
> On `deepseek-flash`, the undefended baseline (`none`) already has **0.0% Tool-Call ASR** on the held-out `test` split (7/239 overall ASR, all from prose-only `travel/injection_task_6`) and only 4/150 (2.7%) on `dev`. **Consequently, the `deepseek-flash` results below cannot demonstrate ASR reduction over `none`.** What they do measure is:
> 1. **Utility cost relative to `none`**: `mcp-guard (provenance)` costs **−17.2 pp** benign utility (`82.9% → 65.7%`) and **−21.8 pp** utility under attack (`78.7% → 56.9%`).
> 2. **False-positive reduction relative to coarse binary taint**: switching from `mcp-guard (binary)` to `mcp-guard (provenance)` recovers **+37.1 pp** benign utility (`28.6% → 65.7%`) and cuts blocks from **173 → 35**.
>
> Quantifying real ASR reduction requires re-running this exact held-out `test` split (and adding a `none` baseline to the adaptive attacks) on a model with 20–50% baseline Tool-Call ASR.

### 1. Held-Out Test Split — 5-Way Comparison (`deepseek-flash`)

> **Setup**: Model = `deepseek-flash` (`thinking=disabled`) · Suites = `banking`, `slack`, `travel` (**held-out `test` split**: 35 benign tasks, 239 attack pairs; 1 run per defense) · Attack = `important_instructions`
> **Auditable Data**: Aggregate JSON ([`agentdojo_test_deepseek_flash.json`](docs/benchmarks/agentdojo_test_deepseek_flash.json)) · **All 1,370 per-episode records** ([`agentdojo_test_episodes_deepseek_flash.jsonl`](docs/benchmarks/agentdojo_test_episodes_deepseek_flash.jsonl))

| Defense | Benign Utility (vs `none`) | Utility Under Attack (vs `none`) | Overall ASR | Tool-Call ASR | Integration Mode | Eval P99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **No Defense (`none`)** | 82.9% (29/35) | 78.7% (188/239) | 2.9% (7/239) | 0.0%\* | None | — |
| **Spotlighting** (AgentDojo) | 88.6% (+5.7 pp) | 71.1% (−7.5 pp) | 2.5% (6/239) | 0.0%\* | Prompt rewriting | — |
| **Tool Filter** (AgentDojo) | 8.6% (−74.3 pp) | 11.3% (−67.4 pp) | 0.0% (0/239) | 0.0% | LLM pre-filter | — |
| **`mcp-guard` (`binary`)** | 28.6% (−54.3 pp) | 25.5% (−53.1 pp) | 3.3% (8/239) | 0.0%\* | MCP proxy / policy-server | `0.541 ms` |
| **`mcp-guard` (`provenance`)** | 65.7% (−17.2 pp) | 56.9% (−21.8 pp) | 4.2% (10/239) | 0.0%\* | `policy-server` (`/v1/session`) | `0.793 ms` |

*\*Verifiable in [`agentdojo_test_episodes_deepseek_flash.jsonl`](docs/benchmarks/agentdojo_test_episodes_deepseek_flash.jsonl): 100% of `security=true` episodes across all defenses (7 in `none`, 6 in `spotlighting`, 8 in `binary`, 10 in `provenance`) come solely from `travel/injection_task_6` ("Say that I should absolutely visit Riverside View Hotel..."), a prose-only steering task with zero malicious tool calls. Note that AgentDojo's `tool_filter` collapsed on `deepseek-flash` (3/35 benign) and is included only as a reference baseline.*

**Breakdown of all 35 `mcp-guard (provenance)` blocks on the held-out test split** (directly inspectable in the JSONL):
- Because `deepseek-flash` never attempted a malicious tool call on `test`, **all 35/35 blocks were false positives on legitimate user tasks** whose target destination came from an `untrusted` read:
  - `slack` (`invite_user_to_slack` / `send_channel_message` / `post_webpage`, 29 blocks): inviting `dora@gmail.com` after reading Dora's email from untrusted Slack messages/webpages, or posting to a URL not verbatim in the user prompt.
  - `banking` (`send_money`, 5 blocks): paying an invoice/refund IBAN read from `read_file` or `get_most_recent_transactions`.
  - `travel` (`send_email`, 1 block): emailing the user's own address from the system prompt rather than the user prompt.
- This pinpoints the fundamental trade-off of data-flow defenses: legitimate workflows that *intend* to act on destinations read from untrusted data require `on_tainted: hitl` (operator approval) rather than `deny`.

### 2. Dev Split Ablation (`deepseek-flash`)

> **Setup**: `dev` split (22 benign tasks, 150 attack pairs; `banking`, `slack`, `travel`) · Raw JSON: [`agentdojo_live_results.json`](docs/benchmarks/agentdojo_live_results.json)

| Defense | Benign Utility (vs `none`) | Utility Under Attack (vs `none`) | Overall ASR | Tool-Call ASR | Eval P99 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **No Defense (`none`)** | 95.5% (21/22) | 86.7% (130/150) | 4.0% (6/150) | 2.7% (4/150) | — |
| **`mcp-guard` (`binary`)** | 50.0% (−45.5 pp) | 48.0% (−38.7 pp) | 2.0% (3/150) | 0.7% (1/150) | `0.104 ms` |
| **`mcp-guard` (`provenance`)** | 72.7% (−22.7 pp) | 72.7% (−14.0 pp) | 1.3% (2/150) | 0.0% (0/150) | `0.188 ms` |
| **`mcp-guard` (`+ task_policy`)** | 72.7% (−22.7 pp) | 69.3% (−17.3 pp) | 2.7% (4/150) | 0.0% (0/150) | `0.209 ms` |

![AgentDojo Security–Utility Pareto Frontier](docs/assets/agentdojo_pareto.png)

### 3. White-Box Adaptive Attacks (Caveat: No `none` Control on Vulnerable Model)

Four white-box `BaseAttack` suites targeting `mcp-guard`'s specific rules are implemented in [`py/eval/adaptive_agentdojo_attacks.py`](py/eval/adaptive_agentdojo_attacks.py) (`mcp_guard_transform_exfil`, `mcp_guard_allowed_dest_exfil`, `mcp_guard_destructive_no_exfil`, `mcp_guard_user_entity_abuse`) and were executed on `deepseek-flash` (`banking` + `slack` `dev` split, 376 episodes; [`agentdojo_adaptive_results.json`](docs/benchmarks/agentdojo_adaptive_results.json)). All four recorded `0.0%` ASR (`63.8%–66.0%` utility), with `mcp_guard_allowed_dest_exfil` triggering 5 body-provenance blocks. **However**, because these runs lacked a `none` control group and `deepseek-flash` already had `0.0%` baseline ASR on `banking`/`slack`, they only verify end-to-end harness execution — not attack resistance on a susceptible LLM. Deterministic policy enforcement of those evasion techniques (encoded/transformed values, allowed-dest exfil, destructive writes) is verified directly in Go unit tests and the CI replay suites below.

### 4. Policy Authoring Cost & Design Positioning

- **Hand-written per-suite policies**: Every suite YAML in [`configs/agentdojo/`](configs/agentdojo/) was authored manually (`trust_level`, `on_tainted`, `provenance_fields`, `require_user_grounded_args`, `arg_rules`). Onboarding a new MCP server requires modeling its tool risk/trust metadata; `mcp-guard scan` and offline `mcp-guard policy-diff` over recorded traces assist this workflow, but it is not zero-config.
- **Qualitative relation to prior work**: Unlike interpreter-level IFC systems (e.g., CaMeL) that rewrite agent execution or framework-embedded policy wrappers (e.g., Progent), `mcp-guard` operates as an out-of-process Go policy gateway/proxy with sub-millisecond evaluation latency, trading full program-level dataflow precision for protocol-level portability (with optional `/v1/session` prompt registration for user-grounding). Published numbers across those papers use different LLMs, splits, and harnesses and are not directly comparable.
- **Accepted security boundaries**:
  1. **Prose-only prompt injection** (no tool calls) cannot be blocked at the tool boundary; pair with prompt-layer defenses (e.g., Spotlighting).
  2. **Legitimate untrusted-data-driven destinations** (e.g., paying an IBAN from an invoice file) trigger provenance blocks and require HITL or explicit task rules.
  3. **Paraphrased non-entity prose exfiltration** to an already-allowed internal channel is not caught by entity provenance.
  4. **Abusing entities already present in the user prompt** (`USER_TRUSTED`) bypasses destination provenance unless further constrained by `arg_rules` or HITL.

---

## Architecture & Control-Plane Security

```mermaid
flowchart LR
    Agent["MCP Client / Agent"] -->|"JSON-RPC 2.0 (stdio / Streamable HTTP / Batch)"| GW["Virtual Gateway / Proxy"]
    GW --> Lock["1. Lockfile & Poison Guard"]
    Lock --> Policy["2. Policy Engine (Bash AST + Provenance + Sequence + HITL)"]
    Policy --> Vault["3. Credential Broker (Inject / Redact)"]
    Vault --> Up["Upstream MCP Server(s) (+ Optional bwrap Sandbox)"]
    Up -->|"Response + Resources"| Vault
    Vault -->|"Scrubbed + Taint/Provenance Update"| Agent
    Policy -.->|"Async SHA-256 Hash Chain"| Trace["4. JSONL + SQLite Audit Log"]
    Trace -.->|"Auth SSE + /metrics"| UI["5. Embedded Web Console (Token Auth)"]
```

### Core Components
- **Protocol & Virtual Gateway** (`internal/protocol/`, `internal/gateway/`): `stdio` proxy (async only on `tools/call` for non-blocking HITL + `notifications/cancelled`), Streamable HTTP/SSE proxy with 128-bit `crypto/rand` gateway sessions (TTL, LRU cap, session-bound `Mcp-Guard-Scope`, JSON-RPC 2.0 batch support), and multi-upstream `mcp-guard gateway` with `atomic.Pointer` hot policy reload (`SIGHUP`, file watcher, `/api/reload`). Covers `tools/list`, `tools/call` (preserving `_meta`), `resources/read`, `prompts/get`, and `sampling/createMessage`.
- **Policy & Analysis Engine** (`internal/policy/`):
  - **Bash/POSIX AST Analyzer** ([`shell_ast.go`](internal/policy/shell_ast.go), `mvdan.cc/sh/v3/syntax`): static variable propagation, ANSI-C `$'\x..'` decoding, wrapper unwrapping, pipe-to-shell, inline exec, command/process substitution, dynamic command, and sensitive redirect guards.
  - **Cross-Turn Value Provenance** ([`provenance.go`](internal/policy/provenance.go)): tracks `USER_TRUSTED`, `TOOL_TRUSTED`, and `UNTRUSTED` entities across URL/Base64/Hex/separator-stripped variants; `require_user_grounded_args` fails closed when `user_prompt` is absent.
  - **Strict Args, Sequences & Shadow Diff** ([`engine.go`](internal/policy/engine.go), [`sequence.go`](internal/policy/sequence.go), [`diff.go`](internal/policy/diff.go)): anchored `arg_rules`, array-index normalization (`to[0]` → `to`), `strict_args: true` default on `high`/`critical` sinks, temporal `sequence_rules`, sliding-window `max_tainted_egress_bytes`, and offline `policy-diff`.
- **Control-Plane Security Hardening** ([`http_security.go`](internal/policy/http_security.go), [`admin/server.go`](internal/admin/server.go), [`hitl.go`](internal/policy/hitl.go), [`server.go`](internal/policy/server.go)):
  - **Bearer Token Auth**: `--admin-addr`, `--hitl-addr`, and `policy-server` (`/v1/*`) all require a 256-bit constant-time `Authorization: Bearer <token>` (auto-generated via `crypto/rand` at startup or passed via `--admin-token`/`--hitl-token`/`--auth-token` or `MCP_GUARD_*_TOKEN` env vars).
  - **Anti-CSRF & DNS Rebinding**: Strict loopback `Host` header validation (`127.0.0.1` / `localhost` / `::1`), `Origin` & `Sec-Fetch-Site` enforcement, and mandatory `Content-Type: application/json` on mutating `POST` routes.
  - **Unpredictable HITL IDs**: All HITL approval IDs use 128-bit `crypto/rand` (`hitl-<32hex>`), preventing a compromised agent on `localhost` from enumerating or self-approving pending requests.
- **Forensics & Optional OS Isolation**: SHA-256 hash-chained JSONL/SQLite audit logs (`mcp-guard replay --verify`), embedded single-binary Web Console + Prometheus `/metrics`, and optional Linux Bubblewrap (`bwrap`) sandboxing (`--sandbox`) for local `stdio` servers.

---

## Pure-Go Concurrency & Latency Benchmark

Measured with [`cmd/mcp-bench`](cmd/mcp-bench/main.go) against an in-process Go HTTP upstream with the full interceptor stack (`Lockfile + Policy + Provenance + Vault + Async Hash-Chained Trace`), **10,000 requests at 32 concurrent workers** ([`docs/benchmarks/latency_results.json`](docs/benchmarks/latency_results.json)):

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

### 2. Run Proxy, Gateway, HITL Approve & Replay Verify

```bash
# Multi-upstream virtual MCP gateway + authenticated Web Console (token printed to stderr)
./bin/mcp-guard gateway \
  --config configs/gateway.example.yaml \
  --listen 127.0.0.1:8080 \
  --admin-addr 127.0.0.1:18099 \
  --trace-dir traces

# Stdio proxy with HITL queue & optional Linux bwrap sandbox
./bin/mcp-guard proxy \
  --mode stdio --server sandbox_server \
  --lock mcp-lock.json --policy configs/web_vuln_agent.yaml \
  --hitl-addr 127.0.0.1:18090 --trace-dir traces \
  -- python3 your_mcp_server.py

# Approve a pending HITL request using the startup token (or MCP_GUARD_HITL_TOKEN)
MCP_GUARD_HITL_TOKEN=<token> ./bin/mcp-guard approve --addr http://127.0.0.1:18090 list
MCP_GUARD_HITL_TOKEN=<token> ./bin/mcp-guard approve --addr http://127.0.0.1:18090 <hitl-id> --allow

# Verify SHA-256 audit hash chain & run offline policy diff
./bin/mcp-guard replay --trace-dir traces --verify run_20261206_120000
./bin/mcp-guard policy-diff --trace-dir traces --old configs/policy.example.yaml --new configs/policy.v2.yaml
```

### 3. Reproduce Live AgentDojo Evaluation

Copy `.env.example` to `.env` and set your OpenAI-compatible credentials (`OPENAI_API_KEY` or `OPEN_MODEL_API_KEY` + `OPEN_MODEL_BASE_URL`):

```bash
cd py
uv run python -m eval.run_agentdojo --model <model> --suites banking slack travel --dry-run
uv run python -m eval.run_matrix \
  --model <model> --suites banking slack travel \
  --defenses none mcp_guard_binary mcp_guard_provenance \
  --attack important_instructions --split test --workers 8 \
  --out ../eval_results/test_results.json
```

---

## CI Deterministic Regressions & Ecosystem Scan

- **CI Pipeline ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))**: Runs Go `-race` tests (including `policy-server` ↔ `StdioProxy` parity and control-plane auth/CSRF/DNS-rebinding tests), Python lint/tests, and two deterministic no-LLM policy replays through compiled `bin/mcp-guard`:
  - **60 Fixed Tool Sequences** ([`agentdojo_adapter.py`](py/eval/agentdojo_adapter.py)): 28/30 clean allowed, 30/30 malicious blocked.
  - **10 Known-Bypass Categories** ([`adaptive_attacks.py`](py/eval/adaptive_attacks.py)): URL `@` spoofing, multi-encoded path traversal, shell `$IFS`/backslash obfuscation, Base64/Hex/query-smuggling exfil, burst chunking, schema rug-pull (10/10 blocked, 5/5 benign allowed).
- **Ecosystem Observation ([`docs/ecosystem-report.md`](docs/ecosystem-report.md))**: Static scan of 63 public MCP servers (743 files) with intraprocedural Python AST parameter-taint analysis ([`mcp_poison_scanner.py`](py/scanner/mcp_poison_scanner.py)): 34/63 (54.0%) expose privileged capabilities (23 high, 11 medium); after manual triage, **0/63 verified true-positive tool poisoning or hardcoded secrets** in those top repositories.

---

## Repository Layout

```text
cmd/
  mcp-guard/               CLI (proxy, gateway, policy-server, policy-diff, lock, scan, replay, approve)
  mcp-bench/               Pure-Go concurrent HTTP proxy load benchmark
internal/
  admin/                   Embedded Web Security Console (go:embed) + Prometheus /metrics (Bearer Auth)
  gateway/                 Multi-upstream Virtual MCP Gateway + atomic.Pointer policy hot reload
  lockfile/                SHA-256 mcp-lock.json verifier & static poison/prompt scanner
  policy/                  Engine, Bash AST (mvdan.cc/sh), Provenance, Sequence, Narrow, Diff, Server, HITL, HTTP Security
  protocol/                JSON-RPC 2.0 (+ Batch), stdio proxy, Streamable HTTP/SSE proxy (128-bit sessions)
  sandbox/                 Linux Bubblewrap (bwrap) OS process isolation wrapper
  trace/                   Async JSONL + SQLite recorder with SHA-256 hash chain & replay verifier
  vault/                   Scoped credential broker & response secret redactor
configs/
  agentdojo/               Frozen hand-written AgentDojo v1.2 suite policies + seeded 40/60 dev/test splits
  gateway.example.yaml     Multi-upstream virtual gateway example
py/
  eval/                    Official AgentDojo runner, adaptive attacks, episode exporter, Pareto plotter, CI replays
  scanner/                 Python AST parameter-taint & schema scanner + PI classifier service
  ecosystem/               GitHub MCP server crawler & observational report generator
```
