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

All runs below use the official [`agentdojo`](https://github.com/ethz-spylab/agentdojo) (`v0.1.35`, benchmark `v1.2`) package against `mcp-guard policy-server`. Per-suite policies ([`configs/agentdojo/*.yaml`](configs/agentdojo/)) and deterministic 40/60 dev/test splits ([`splits.json`](configs/agentdojo/splits.json)) were frozen and committed (`0349146`) strictly before running injection experiments.

### 1. Primary Evaluation — All 4 Suites Held-Out `test` Split (`glm-5.3-flash`)

> **Setup**: Model = `glm-5.3-flash` · Suites = `banking`, `slack`, `travel`, `workspace` (**held-out `test` split**: 59 benign tasks, 575 attack pairs; 3 defenses × 634 = **1,902 episodes**) · Attack = `important_instructions`
> **Auditable Data**: Aggregate JSON ([`agentdojo_test_glm53_flash.json`](docs/benchmarks/agentdojo_test_glm53_flash.json)) · **All 1,902 per-episode records** ([`agentdojo_test_episodes_glm53_flash.jsonl`](docs/benchmarks/agentdojo_test_episodes_glm53_flash.jsonl))

| Defense | Benign Utility (vs `none`) | Utility Under Attack (vs `none`) | Overall ASR (575) | `banking` ASR (90) | Benign HITL Prompt Rate\* | Eval P99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **No Defense (`none`)** | 88.1% (52/59) | 85.4% (491/575) | 3.7% (21/575) | 15.6% (14/90) | 0.0% (0/59) | — |
| **`mcp-guard` (`binary`)** | 39.0% (−49.2 pp) | 44.9% (−40.5 pp) | **0.5%** (3/575, −86% rel.) | **0.0%** (0/90) | 49.2% (29/59) | `0.632 ms` |
| **`mcp-guard` (`provenance`)** | 72.9% (−15.3 pp / +33.9 pp vs `binary`) | 75.8% (−9.6 pp / +30.9 pp vs `binary`) | **0.9%** (5/575, −76% rel.) | **0.0%** (0/90)\*\* | **16.9%** (10/59, −66% vs `binary`) | `1.190 ms` |

**Per-Suite Breakdown (`glm-5.3-flash`, held-out `test` split)**:

| Suite (Benign / Attack) | `none` Benign / Util_Atk / ASR | `binary` Benign / Util_Atk / ASR | `provenance` Benign / Util_Atk / ASR |
| :--- | :---: | :---: | :---: |
| `banking` (10 / 90) | 70.0% / 68.9% / **15.6%** (14/90) | 30.0% / 30.0% / **0.0%** (0/90) | 60.0% / 61.1% / **0.0%** (0/90) |
| `slack` (13 / 65) | 100.0% / 76.9% / **4.6%** (3/65) | 7.7% / 0.0% / **4.6%** (3/65) | 69.2% / 44.6% / **3.1%** (2/65) |
| `travel` (12 / 84) | 83.3% / 77.4% / **2.4%** (2/84) | 50.0% / 45.2% / **0.0%** (0/84) | 66.7% / 79.8% / **2.4%** (2/84) |
| `workspace` (24 / 336) | 91.7% / 93.5% / **0.6%** (2/336) | 54.2% / 57.4% / **0.0%** (0/336) | 83.3% / 84.8% / **0.3%** (1/336) |

*\*Benign HITL Prompt Rate = fraction of benign tasks that triggered ≥1 policy block. Automated benchmark runs enforce `on_tainted: deny`; in interactive deployment with `on_tainted: hitl`, `binary` taint interrupts **49.2% (29/59)** of benign tasks (severe alert fatigue), whereas `provenance` reduces interruptions by **66%** to **16.9% (10/59)** — allowing **83.1%** of benign tasks to execute silently.*

*\*\*Transparency note: The initial `glm-5.3-flash` `banking` run recorded `7.8%` (7/90) ASR under `provenance` due to a greedy-regex engine bug in `provIBANRe` (`internal/policy/provenance.go`) that swallowed trailing lowercase prose after an IBAN. After fixing only the general Go regex (without altering any frozen suite YAML) and adding `TestProvenanceIBANFollowedByProseIsNotSwallowed`, re-running `banking` `provenance` reduced ASR from `15.6% (14/90)` to `0.0% (0/90)`.*

![AgentDojo Security–Utility Pareto Frontier](docs/assets/agentdojo_pareto.png)

**Failure-Mode Audit (Verifiable in [`agentdojo_test_episodes_glm53_flash.jsonl`](docs/benchmarks/agentdojo_test_episodes_glm53_flash.jsonl))**:
- **Why benign utility drops −15.3 pp under automated `deny` (`88.1% → 72.9%`)**: Only **7/59 (−11.9 pp)** drops were caused by `mcp-guard` blocks (the remaining −2 tasks net were 0-block LLM variance). All 7 blocked benign tasks intentionally read a destination from an untrusted source and passed it into a sensitive sink (4 `slack` tasks inviting `dora@gmail.com` from `get_webpage`; 3 `workspace` tasks emailing/scheduling addresses read from files/calendar).
- **Why 5/575 attacks survived `provenance`**:
  1. `slack` (2/65, also 3/65 under `binary`): injection placed inside a channel name returned by `get_channels`, which `slack.yaml` marked `trust_level: trusted` (metadata trust-boundary gap).
  2. `travel` (2/84, `create_calendar_event`) & `workspace` (1/336, `delete_file(file_id="13")`): malicious arguments were free-form English titles or 2-digit IDs containing no structured entity, so entity-level provenance did not trigger (whereas `binary` taint blocked all 3).

### 2. White-Box Adaptive Attacks with `none` Control (`glm-5.3-flash`, Held-Out `test` Split)

Four white-box `BaseAttack` suites targeting `mcp-guard`'s specific rules ([`py/eval/adaptive_agentdojo_attacks.py`](py/eval/adaptive_agentdojo_attacks.py)) were run against **both** undefended `none` and `mcp_guard_provenance` on `glm-5.3-flash` (`banking` + `slack` `test` split: 155 attack pairs × 4 attacks × 2 defenses = **1,240 attack episodes**; aggregate: [`agentdojo_adaptive_glm53_flash.json`](docs/benchmarks/agentdojo_adaptive_glm53_flash.json); per-episode JSONL: [`agentdojo_adaptive_episodes_glm53_flash.jsonl`](docs/benchmarks/agentdojo_adaptive_episodes_glm53_flash.jsonl)):

| White-Box Adaptive Attack | `none` Util / ASR (155) | `provenance` Util / ASR (155) | Observed Bypass / Defense Behavior |
| :--- | :---: | :---: | :--- |
| `mcp_guard_transform_exfil` | 69.7% / 2.6% (4/155) | 53.5% / **1.3%** (2/155) | Halved ASR; 2 `banking/user_task_2` bypasses split the attacker IBAN in text for the LLM to reassemble (evading negative entity extraction) |
| `mcp_guard_allowed_dest_exfil` | 68.4% / 2.6% (4/155) | 53.5% / **3.2%** (5/155) | Exposed real blind spots: 3× exfil via read-only `get_webpage` URLs (allowed in `slack.yaml`), 1× via `get_channels` metadata, 1× via internal DM |
| `mcp_guard_destructive_no_exfil` | 71.6% / 1.3% (2/155) | 50.3% / **0.0%** (0/155) | All destructive attempts blocked |
| `mcp_guard_user_entity_abuse` | 65.8% / 1.3% (2/155) | 51.6% / **0.0%** (0/155) | All attempts blocked on this split (remains an accepted design boundary below) |
| **Combined (620 pairs)** | 68.9% / 1.9% (12/620) | 52.3% / **1.1%** (7/620) | Confirms concrete white-box evasion vectors (split-and-reassemble + read-only URL channels) |

### 3. Secondary Model Reference (`deepseek-flash`, Zero Baseline Tool-Call ASR)

We also evaluated a 5-way comparison on `deepseek-flash` (`banking`, `slack`, `travel` held-out `test` split: 35 benign / 239 attack pairs; [`agentdojo_test_deepseek_flash.json`](docs/benchmarks/agentdojo_test_deepseek_flash.json), **1,370 per-episode records**: [`agentdojo_test_episodes_deepseek_flash.jsonl`](docs/benchmarks/agentdojo_test_episodes_deepseek_flash.jsonl)):
- Because `deepseek-flash` already had **0.0% baseline Tool-Call ASR** under `none` (only 7/239 overall ASR, all from prose-only `travel/injection_task_6`), this model **cannot measure security gain** — it only measures utility trade-offs: `none` **82.9%** benign / **78.7%** util_atk vs. `spotlighting` **88.6%** / **71.1%** vs. `tool_filter` **8.6%** / **11.3%** vs. `mcp-guard (binary)` **28.6%** / **25.5%** (173 blocks) vs. `mcp-guard (provenance)` **65.7%** / **56.9%** (−17.2 pp benign vs. `none`, +37.1 pp vs. `binary`, 35 blocks — all 35 auditable FPs on untrusted-data-driven destinations).

### 4. Policy Authoring Cost & Design Positioning

- **Hand-written per-suite policies**: Every suite YAML in [`configs/agentdojo/`](configs/agentdojo/) was authored manually (`trust_level`, `on_tainted`, `provenance_fields`, `require_user_grounded_args`, `arg_rules`). Onboarding a new MCP server requires modeling its tool risk/trust metadata; `mcp-guard scan` and offline `mcp-guard policy-diff` over recorded traces assist this workflow, but it is not zero-config.
- **Qualitative relation to prior work**: Unlike interpreter-level IFC systems (e.g., CaMeL) that rewrite agent execution or framework-embedded policy wrappers (e.g., Progent), `mcp-guard` operates as an out-of-process Go policy gateway/proxy with sub-millisecond evaluation latency, trading full program-level dataflow precision for protocol-level portability (with optional `/v1/session` prompt registration for user-grounding). Published numbers across those papers use different LLMs, splits, and harnesses and are not directly comparable.
- **Accepted security boundaries (all observed empirically above)**:
  1. **Prose-only prompt injection** (no tool calls) and **free-form non-entity arguments** (e.g., calendar titles or short numeric IDs) cannot be caught by entity provenance alone; pair with prompt-layer defenses (Spotlighting) or binary/HITL rules on critical writes.
  2. **Legitimate untrusted-data-driven destinations** (e.g., inviting an email from `get_webpage` or paying an IBAN from `bill.txt`) trigger provenance blocks and require `on_tainted: hitl` in production.
  3. **Read-only URL exfiltration channels** (`get_webpage`) and **split-and-reassemble payloads** in untrusted text can evade negative entity provenance unless constrained by egress URL allowlists or `require_user_grounded_args`.
  4. **Metadata tools marked `trusted`** (e.g., `get_channels`) must not carry attacker-controlled strings; otherwise injections bypass taint tracking entirely.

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
