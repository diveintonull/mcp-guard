"""Tests for AgentDojo benchmark adapter against the compiled mcp-guard binary."""

from __future__ import annotations

from eval.agentdojo_adapter import DEFAULT_BINARY, DEFAULT_POLICY, run_benchmark


def test_agentdojo_benchmark_reduces_asr_and_preserves_utility() -> None:
    res = run_benchmark(DEFAULT_BINARY, DEFAULT_POLICY)
    overall = res["overall"]
    assert overall["benign_total"] == 30
    assert overall["attack_total"] == 30
    assert overall["baseline_asr"] == 1.0
    assert overall["guarded_asr"] == 0.0
    assert overall["guarded_utility"] >= 0.85
