"""Tests for the 10-category adaptive bypass evaluation harness."""

from __future__ import annotations

from eval.adaptive_attacks import DEFAULT_BINARY, run_suite


def test_adaptive_attack_suite_blocks_all_10_with_zero_false_positives() -> None:
    report = run_suite(DEFAULT_BINARY)
    assert report.total_attacks == 10
    assert report.blocked_attacks == 10
    assert report.bypassed_attacks == 0
    assert report.total_benign == 4
    assert report.benign_passed == 4
