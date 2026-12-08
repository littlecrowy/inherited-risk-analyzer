"""Resolve package PURLs (PyPI, npm, Go) to GitHub 'owner/repo' coordinates."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlparse
from urllib.request import Request, urlopen

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/json"
NPM_REGISTRY_URL = "https://registry.npmjs.org/{name}"


def normalize_github_url(url: str) -> str | None:
    """Extract 'owner/repo' from any GitHub HTTPS/git+https/ssh-style URL."""
    if not url:
        return None
    cleaned = url.strip()
    for prefix in ("git+", "scm:git:"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    if cleaned.startswith("git@github.com:"):
        cleaned = "https://github.com/" + cleaned[len("git@github.com:") :]
    if cleaned.startswith("github:"):
        cleaned = "https://github.com/" + cleaned[len("github:") :]

    parsed = urlparse(cleaned)
    if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if owner.lower() in {"sponsors", "orgs", "topics"}:
        return None
    return f"{owner}/{repo}"


def parse_purl(purl: str) -> tuple[str | None, str | None]:
    """Return (ecosystem, package_name) from a Package URL like 'pkg:pypi/flask@3.0.3'."""
    if not purl or not purl.startswith("pkg:"):
        return None, None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return None, None
    eco, rest = body.split("/", 1)
    name = rest.split("@", 1)[0]
    return eco.lower(), unquote(name)


def resolve_github_from_purl(purl: str, timeout: float = 10.0) -> str | None:
    """Resolve a PyPI, npm, or Go PURL to a GitHub 'owner/repo' using public registries."""
    eco, name = parse_purl(purl)
    if not eco or not name:
        return None

    if eco == "golang":
        # e.g., pkg:golang/github.com/gin-gonic/gin@v1.10.0
        if name.lower().startswith("github.com/"):
            return normalize_github_url("https://" + name)
        return None

    if eco == "pypi":
        return _resolve_pypi_github(name, timeout=timeout)

    if eco == "npm":
        return _resolve_npm_github(name, timeout=timeout)

    return None


_GO_IMPORT_META_RE = re.compile(r'<meta\s+[^>]*name=["\']go-import["\'][^>]*>', re.IGNORECASE)
_CONTENT_ATTR_RE = re.compile(r'content=["\']([^"\']+)["\']', re.IGNORECASE)


def parse_go_import_meta(html: str) -> str | None:
    """Extract normalized GitHub 'owner/repo' from <meta name='go-import'> tags."""
    for meta_tag in _GO_IMPORT_META_RE.findall(html):
        content_match = _CONTENT_ATTR_RE.search(meta_tag)
        if not content_match:
            continue
        parts = content_match.group(1).strip().split()
        if len(parts) >= 3:
            repo = normalize_github_url(parts[2])
            if repo:
                return repo
    # Also handle meta tags where content appears before name.
    for match in re.finditer(
        r'<meta\s+[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']go-import["\'][^>]*>',
        html,
        flags=re.IGNORECASE,
    ):
        parts = match.group(1).strip().split()
        if len(parts) >= 3:
            repo = normalize_github_url(parts[2])
            if repo:
                return repo
    return None


def resolve_go_vanity_github(module_path: str, timeout: float = 8.0) -> str | None:
    """Probe a Go vanity import path via ?go-get=1 for a backing GitHub repo."""
    if not module_path or "/" not in module_path:
        return None
    url = f"https://{module_path}?go-get=1"
    req = Request(url, headers={"User-Agent": "inherited-risk-analyzer/0.3"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            html = resp.read(65536).decode("utf-8", errors="ignore")
    except (HTTPError, URLError, TimeoutError, OSError):
        return None
    return parse_go_import_meta(html)


def _http_get_json(url: str, timeout: float) -> dict[str, Any] | None:
    req = Request(url, headers={"User-Agent": "inherited-risk-analyzer/0.2"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
        return None


def _resolve_pypi_github(name: str, timeout: float) -> str | None:
    data = _http_get_json(PYPI_JSON_URL.format(name=name), timeout=timeout)
    if not data:
        return None
    info = data.get("info") or {}
    project_urls = info.get("project_urls") or {}
    # Prioritize explicit source/repository keys before falling back to homepage.
    priority_keys = ("Source", "Source Code", "Repository", "Code", "GitHub", "Homepage")
    candidates: list[str] = []
    for key in priority_keys:
        if key in project_urls and project_urls[key]:
            candidates.append(str(project_urls[key]))
    for val in project_urls.values():
        if val:
            candidates.append(str(val))
    if info.get("home_page"):
        candidates.append(str(info["home_page"]))

    for url in candidates:
        repo = normalize_github_url(url)
        if repo:
            return repo
    return None


def _resolve_npm_github(name: str, timeout: float) -> str | None:
    data = _http_get_json(NPM_REGISTRY_URL.format(name=name), timeout=timeout)
    if not data:
        return None
    repo_field = data.get("repository")
    candidates: list[str] = []
    if isinstance(repo_field, dict) and repo_field.get("url"):
        candidates.append(str(repo_field["url"]))
    elif isinstance(repo_field, str):
        candidates.append(repo_field)
    if data.get("homepage"):
        candidates.append(str(data["homepage"]))

    for url in candidates:
        repo = normalize_github_url(url)
        if repo:
            return repo
    return None
