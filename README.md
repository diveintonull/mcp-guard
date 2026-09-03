# mcp-guard

Transparent runtime security gateway and observability platform for MCP (Model Context Protocol) agents.

## Architecture

- **Go Data Plane** (`cmd/`, `internal/`): Low-latency transparent proxy for MCP `stdio` and Streamable HTTP / SSE transports, SHA-256 schema lockfile guard (anti-Rug Pull & tool poisoning scanner), session-level taint & declarative policy engine, credential broker, and async JSONL/SQLite trace recording.
- **Python Detection & Evaluation Plane** (`py/`): Deep AST/schema poisoning scanner, optional prompt-injection classifier service, AgentDojo evaluation adapter, adaptive bypass suite, concurrency latency benchmarks, and open-source MCP ecosystem security scanner.

## Quick Start

```bash
make build
make test
make py-sync
make py-test
```
