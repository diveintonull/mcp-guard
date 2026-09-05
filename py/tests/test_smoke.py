"""Smoke tests for mcp-guard Python workspace."""

import ecosystem
import eval as eval_pkg
import scanner


def test_packages_importable() -> None:
    assert scanner is not None
    assert ecosystem is not None
    assert eval_pkg is not None
