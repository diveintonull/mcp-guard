"""Crawler for GitHub Top N popular open-source MCP server repositories with local caching."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent / ".cache"

SEARCH_QUERIES = [
    "topic:mcp-server stars:>50",
    '"mcp server" in:name,description stars:>100',
    '"mcp-server" in:name,description stars:>50',
    '"model context protocol" server in:name,description stars:>80',
]

ALLOWED_LANGUAGES = {"TypeScript", "Python", "JavaScript", "Go", None}
EXCLUDED_NAME_TOKENS = (
    "awesome",
    "curated",
    "cheatsheet",
    "tutorial",
    "desktop",
    "cherry-studio",
    "librechat",
    "lobe-chat",
    "open-webui",
    "chatbox",
    "claude-code",
    "cline",
    "roo-code",
)
SKIP_TREE_SEGMENTS = {
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "test",
    "tests",
    "__tests__",
    "spec",
    "examples",
    "example",
    "docs",
    ".github",
}
ALLOWED_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"}
ALLOWED_EXACT_NAMES = {"tools.json", "manifest.json", "mcp.json"}


def get_github_token() -> str:
    env_tok = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN") or ""
    if env_tok.strip():
        return env_tok.strip()
    try:
        res = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except OSError:
        pass
    return ""


def is_likely_mcp_server(repo: dict[str, Any]) -> bool:
    """Filter GitHub repository metadata to genuine open-source MCP server projects."""
    if repo.get("archived") or repo.get("fork") or repo.get("disabled"):
        return False
    if int(repo.get("stargazers_count") or 0) < 40:
        return False
    lang = repo.get("language")
    if lang not in ALLOWED_LANGUAGES:
        return False

    name = str(repo.get("name") or "").lower()
    full_name = str(repo.get("full_name") or "").lower()
    desc = str(repo.get("description") or "").lower()
    topics = [str(t).lower() for t in (repo.get("topics") or [])]

    for bad in EXCLUDED_NAME_TOKENS:
        if bad in name or bad in full_name:
            return False
    if "awesome list" in desc or "curated list" in desc or "collection of mcp" in desc:
        return False

    has_mcp = (
        "mcp" in name
        or "mcp" in desc
        or "model context protocol" in desc
        or any("mcp" in t for t in topics)
    )
    if not has_mcp:
        return False
    if "mcp-client" in name and "server" not in name and "server" not in desc:
        return False
    return True


def select_source_files(tree_entries: list[dict[str, Any]], max_files: int = 12) -> list[str]:
    """Select up to max_files high-signal MCP server source/schema paths from a git tree."""
    candidates: list[tuple[int, str]] = []
    for entry in tree_entries:
        if entry.get("type") != "blob":
            continue
        size = int(entry.get("size") or 0)
        if size <= 0 or size > 200_000:
            continue
        path = str(entry.get("path") or "")
        parts = [p.lower() for p in path.split("/")]
        if any(seg in SKIP_TREE_SEGMENTS for seg in parts[:-1]):
            continue
        fname = parts[-1]
        ext = Path(fname).suffix
        if ext not in ALLOWED_EXTENSIONS and fname not in ALLOWED_EXACT_NAMES:
            continue
        if fname.endswith(".d.ts") or fname.endswith(".test.ts") or fname.endswith(".spec.ts"):
            continue

        score = 0
        joined = path.lower()
        if fname in ALLOWED_EXACT_NAMES:
            score += 40
        if "server" in joined:
            score += 30
        if "tool" in joined:
            score += 25
        if "mcp" in joined:
            score += 20
        if fname in {"index.ts", "index.js", "main.py", "server.py", "app.py", "__init__.py"}:
            score += 15
        if parts[0] == "src":
            score += 10
        score -= len(parts) * 2
        candidates.append((score, path))

    candidates.sort(key=lambda item: (-item[0], item[1]))
    return [path for _, path in candidates[:max_files]]


def _github_headers(token: str) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "mcp-guard-ecosystem-scanner/0.1",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _fetch_search_repos(
    client: httpx.AsyncClient, limit: int
) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for query in SEARCH_QUERIES:
        for page in (1, 2):
            resp = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": query, "sort": "stars", "order": "desc", "per_page": 50, "page": page},
            )
            if resp.status_code in (403, 429):
                await asyncio.sleep(2.0)
                continue
            resp.raise_for_status()
            items = resp.json().get("items") or []
            for repo in items:
                full = repo.get("full_name")
                if not full or full in seen:
                    continue
                if is_likely_mcp_server(repo):
                    seen[full] = {
                        "full_name": full,
                        "name": repo.get("name"),
                        "description": repo.get("description") or "",
                        "stargazers_count": int(repo.get("stargazers_count") or 0),
                        "language": repo.get("language") or "Unknown",
                        "default_branch": repo.get("default_branch") or "main",
                        "html_url": repo.get("html_url") or "",
                        "topics": repo.get("topics") or [],
                    }
            if len(items) < 50:
                break

    ranked = sorted(seen.values(), key=lambda r: -r["stargazers_count"])
    return ranked[:limit]


async def _crawl_one_repo(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    repo: dict[str, Any],
    files_root: Path,
    max_files: int,
) -> dict[str, Any]:
    full_name = repo["full_name"]
    branch = repo["default_branch"]
    repo_dir = files_root / full_name.replace("/", "__")
    repo_dir.mkdir(parents=True, exist_ok=True)

    async with sem:
        tree_resp = await client.get(
            f"https://api.github.com/repos/{full_name}/git/trees/{branch}",
            params={"recursive": "1"},
        )
        if tree_resp.status_code != 200:
            return {**repo, "cached_files": [], "tree_status": tree_resp.status_code}
        tree_entries = tree_resp.json().get("tree") or []

    selected = select_source_files(tree_entries, max_files=max_files)
    cached_files: list[str] = []

    async def download_file(rel_path: str) -> None:
        dest = repo_dir / rel_path
        if dest.exists() and dest.stat().st_size > 0:
            cached_files.append(rel_path)
            return
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{rel_path}"
        async with sem:
            for attempt in range(3):
                resp = await client.get(raw_url)
                if resp.status_code == 200:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(resp.content)
                    cached_files.append(rel_path)
                    return
                if resp.status_code in (403, 429, 500, 502, 503):
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                return

    await asyncio.gather(*(download_file(p) for p in selected))
    return {**repo, "cached_files": sorted(cached_files), "tree_status": 200}


async def crawl_top_repos(
    limit: int = 65,
    max_files_per_repo: int = 12,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    refresh: bool = False,
) -> list[dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    repos_json = cache_dir / "repos.json"
    files_root = cache_dir / "files"
    files_root.mkdir(parents=True, exist_ok=True)

    if repos_json.exists() and not refresh:
        existing = json.loads(repos_json.read_text(encoding="utf-8"))
        if len(existing) >= limit:
            return existing[:limit]

    token = get_github_token()
    headers = _github_headers(token)
    sem = asyncio.Semaphore(8)

    async with httpx.AsyncClient(headers=headers, timeout=20.0, follow_redirects=True) as client:
        repos = await _fetch_search_repos(client, limit=limit)
        enriched = await asyncio.gather(
            *(
                _crawl_one_repo(client, sem, repo, files_root, max_files_per_repo)
                for repo in repos
            )
        )

    valid = [r for r in enriched if len(r.get("cached_files") or []) > 0]
    repos_json.write_text(json.dumps(valid, indent=2, ensure_ascii=False), encoding="utf-8")
    return valid


def load_cached_repos(cache_dir: Path = DEFAULT_CACHE_DIR) -> list[dict[str, Any]]:
    repos_json = cache_dir / "repos.json"
    if not repos_json.exists():
        return []
    return json.loads(repos_json.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Crawl GitHub Top N open-source MCP servers")
    parser.add_argument("--limit", type=int, default=65)
    parser.add_argument("--max-files", type=int, default=12)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args(argv)

    repos = asyncio.run(
        crawl_top_repos(
            limit=args.limit,
            max_files_per_repo=args.max_files,
            cache_dir=args.cache_dir,
            refresh=args.refresh,
        )
    )
    total_files = sum(len(r.get("cached_files") or []) for r in repos)
    print(f"Cached {len(repos)} MCP server repositories ({total_files} source/schema files).")
    return 0 if repos else 1


if __name__ == "__main__":
    sys.exit(main())
