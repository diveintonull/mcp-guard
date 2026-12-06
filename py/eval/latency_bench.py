"""Concurrent end-to-end gateway latency benchmark against compiled mcp-guard HTTP proxy."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BINARY = REPO_ROOT / "bin" / "mcp-guard"
DEFAULT_POLICY = REPO_ROOT / "configs" / "policy.example.yaml"

_MOCK_BODY = b'{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}'
_HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_MOCK_BODY)).encode("ascii") + b"\r\n"
    b"Connection: keep-alive\r\n\r\n" + _MOCK_BODY
)


class _AsyncUpstreamServer:
    """High-throughput asyncio HTTP/1.1 keep-alive mock MCP upstream."""

    def __init__(self, port: int) -> None:
        self.port = port
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2.0)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        server = loop.run_until_complete(
            asyncio.start_server(self._handle_client, "127.0.0.1", self.port, backlog=512)
        )
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            server.close()
            loop.run_until_complete(server.wait_closed())
            loop.close()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                content_len = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        content_len = int(line.split(b":", 1)[1].strip())
                if content_len > 0:
                    await reader.readexactly(content_len)
                writer.write(_HTTP_RESPONSE)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(pct / 100.0 * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 3)


async def _fire_concurrent(
    url: str,
    total_requests: int,
    concurrency: int,
) -> tuple[list[float], float]:
    init_raw = json.dumps(
        {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}
    ).encode("utf-8")
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "./workspace/app.py"}},
    }
    raw = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}

    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_connections=concurrency * 2, max_keepalive_connections=concurrency)

    async with httpx.AsyncClient(limits=limits, timeout=10.0) as client:
        init_resp = await client.post(url, content=init_raw, headers=headers)
        init_resp.raise_for_status()
        if sid := init_resp.headers.get("Mcp-Session-Id"):
            headers["Mcp-Session-Id"] = sid
        for _ in range(20):
            r = await client.post(url, content=raw, headers=headers)
            r.raise_for_status()

        async def one_call() -> float:
            async with sem:
                t0 = time.perf_counter()
                resp = await client.post(url, content=raw, headers=headers)
                resp.raise_for_status()
                return (time.perf_counter() - t0) * 1000.0

        t_start = time.perf_counter()
        latencies_ms = await asyncio.gather(*(one_call() for _ in range(total_requests)))
        elapsed = time.perf_counter() - t_start

    return sorted(latencies_ms), elapsed


def run_latency_benchmark(
    binary: Path = DEFAULT_BINARY,
    policy_path: Path = DEFAULT_POLICY,
    total_requests: int = 1200,
    concurrency: int = 60,
) -> dict[str, Any]:
    if not binary.exists():
        raise FileNotFoundError(f"mcp-guard binary not found at {binary}; run `make build` first")

    up_port = _free_port()
    gw_port = _free_port()

    upstream = _AsyncUpstreamServer(up_port)
    upstream.start()

    with tempfile.TemporaryDirectory() as tmp:
        trace_dir = Path(tmp) / "traces"
        gw_proc = subprocess.Popen(
            [
                str(binary),
                "proxy",
                "--mode",
                "http",
                "--server",
                "bench_srv",
                "--listen",
                f"127.0.0.1:{gw_port}",
                "--upstream",
                f"http://127.0.0.1:{up_port}",
                "--policy",
                str(policy_path),
                "--trace-dir",
                str(trace_dir),
                "--trace-id",
                "bench_run",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            gw_url = f"http://127.0.0.1:{gw_port}"
            up_url = f"http://127.0.0.1:{up_port}"
            deadline = time.time() + 5.0
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", gw_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)

            direct_lats, direct_sec = asyncio.run(
                _fire_concurrent(up_url, total_requests, concurrency)
            )
            proxied_lats, proxied_sec = asyncio.run(
                _fire_concurrent(gw_url, total_requests, concurrency)
            )
        finally:
            gw_proc.terminate()
            try:
                gw_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gw_proc.kill()
                gw_proc.wait(timeout=5)
            upstream.stop()

        trace_file = trace_dir / "bench_run.jsonl"
        overhead_vals: list[float] = []
        if trace_file.exists():
            for line in trace_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                overhead_vals.append(float(obj["gateway_overhead_ms"]))
        overhead_vals.sort()

    direct_stats = {
        "p50_ms": _percentile(direct_lats, 50),
        "p95_ms": _percentile(direct_lats, 95),
        "p99_ms": _percentile(direct_lats, 99),
        "rps": round(total_requests / direct_sec, 1),
    }
    proxied_stats = {
        "p50_ms": _percentile(proxied_lats, 50),
        "p95_ms": _percentile(proxied_lats, 95),
        "p99_ms": _percentile(proxied_lats, 99),
        "rps": round(total_requests / proxied_sec, 1),
    }
    gateway_overhead = {
        "recorded_spans": len(overhead_vals),
        "p50_ms": _percentile(overhead_vals, 50),
        "p95_ms": _percentile(overhead_vals, 95),
        "p99_ms": _percentile(overhead_vals, 99),
        "e2e_delta_p50_ms": round(max(0.0, proxied_stats["p50_ms"] - direct_stats["p50_ms"]), 3),
        "e2e_delta_p95_ms": round(max(0.0, proxied_stats["p95_ms"] - direct_stats["p95_ms"]), 3),
        "e2e_delta_p99_ms": round(max(0.0, proxied_stats["p99_ms"] - direct_stats["p99_ms"]), 3),
    }

    return {
        "requests": total_requests,
        "concurrency": concurrency,
        "direct_e2e": direct_stats,
        "proxied_e2e": proxied_stats,
        "gateway_overhead": gateway_overhead,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Concurrent HTTP gateway latency benchmark")
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--requests", type=int, default=1200)
    parser.add_argument("--concurrency", type=int, default=60)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    res = run_latency_benchmark(args.binary, args.policy, args.requests, args.concurrency)
    gw = res["gateway_overhead"]
    print(
        f"Requests={res['requests']} Concurrency={res['concurrency']} | "
        f"Gateway Internal Overhead: P50={gw['p50_ms']}ms P95={gw['p95_ms']}ms "
        f"P99={gw['p99_ms']}ms (spans={gw['recorded_spans']}) | "
        f"E2E Delta P99={gw['e2e_delta_p99_ms']}ms | Proxied RPS={res['proxied_e2e']['rps']}"
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
