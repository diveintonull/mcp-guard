"""Offline unit tests for the GitHub MCP crawler and report generator."""

from __future__ import annotations

import json
from pathlib import Path

from ecosystem.crawl_top_mcp import (
    is_likely_mcp_server,
    load_cached_repos,
    select_source_files,
)


def test_is_likely_mcp_server_filters_noise() -> None:
    good = {
        "full_name": "acme/github-mcp-server",
        "name": "github-mcp-server",
        "description": "MCP server for GitHub repositories and issues",
        "stargazers_count": 420,
        "language": "TypeScript",
        "topics": ["mcp-server"],
        "archived": False,
        "fork": False,
    }
    awesome = {
        "full_name": "someone/awesome-mcp-servers",
        "name": "awesome-mcp-servers",
        "description": "A curated list of MCP servers",
        "stargazers_count": 9000,
        "language": None,
        "topics": ["mcp"],
    }
    client_only = {
        "full_name": "someone/mcp-client-ui",
        "name": "mcp-client",
        "description": "Desktop chat client",
        "stargazers_count": 300,
        "language": "TypeScript",
        "topics": ["mcp"],
    }

    assert is_likely_mcp_server(good) is True
    assert is_likely_mcp_server(awesome) is False
    assert is_likely_mcp_server(client_only) is False


def test_select_source_files_prioritizes_server_code() -> None:
    entries = [
        {"type": "blob", "path": "node_modules/pkg/index.js", "size": 500},
        {"type": "blob", "path": "tests/server.test.ts", "size": 500},
        {"type": "blob", "path": "src/tools/shell_server.ts", "size": 2500},
        {"type": "blob", "path": "src/utils/helper.ts", "size": 800},
        {"type": "blob", "path": "tools.json", "size": 1200},
        {"type": "blob", "path": "huge.ts", "size": 300_000},
    ]
    selected = select_source_files(entries, max_files=3)
    assert "tools.json" in selected
    assert "src/tools/shell_server.ts" in selected
    assert all("node_modules" not in p and "tests/" not in p for p in selected)


def test_load_cached_repos(tmp_path: Path) -> None:
    repos = [{"full_name": "org/srv", "stargazers_count": 100, "cached_files": ["src/index.ts"]}]
    (tmp_path / "repos.json").write_text(json.dumps(repos), encoding="utf-8")
    loaded = load_cached_repos(tmp_path)
    assert len(loaded) == 1
    assert loaded[0]["full_name"] == "org/srv"
