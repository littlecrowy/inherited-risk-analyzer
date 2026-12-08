"""Order-independent CycloneDX SBOM dependency graph parser."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class ComponentNode:
    bom_ref: str
    name: str
    version: str | None
    purl: str | None
    github_repo: str | None  # e.g. "pallets/flask"
    relationship: str  # "ROOT", "DIRECT", "TRANSITIVE", or "UNREACHABLE"
    min_depth: int | None


def extract_github_repo(component: dict[str, Any]) -> str | None:
    """Extract normalized 'owner/repo' from CycloneDX externalReferences if present."""
    for ref in component.get("externalReferences", []) or []:
        url = ref.get("url", "")
        if not url:
            continue
        parsed = urlparse(url)
        if parsed.netloc.lower() in {"github.com", "www.github.com"}:
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            if len(parts) >= 2:
                owner = parts[0]
                repo = parts[1].removesuffix(".git")
                return f"{owner}/{repo}"
    return None


def parse_cyclonedx_sbom(sbom: dict[str, Any]) -> list[ComponentNode]:
    """Parse a CycloneDX JSON SBOM and classify dependencies via BFS from root.

    Using a complete adjacency map before BFS guarantees that dependency depth
    and DIRECT/TRANSITIVE classification are completely invariant to the order
    of entries in the top-level ``dependencies`` array.
    """
    metadata_comp = (sbom.get("metadata") or {}).get("component") or {}
    root_ref: str | None = metadata_comp.get("bom-ref") or metadata_comp.get("name")

    raw_components: dict[str, dict[str, Any]] = {}
    if root_ref:
        raw_components[root_ref] = metadata_comp
    for comp in sbom.get("components", []) or []:
        ref = comp.get("bom-ref") or comp.get("name")
        if ref:
            raw_components[ref] = comp

    # Build full adjacency list first so array ordering never affects classification.
    adjacency: dict[str, list[str]] = {}
    for dep_entry in sbom.get("dependencies", []) or []:
        src = dep_entry.get("ref")
        if not src:
            continue
        targets = dep_entry.get("dependsOn") or []
        adjacency.setdefault(src, []).extend(targets)

    # Shortest-path BFS from root handles cycles and diamond dependencies cleanly.
    depths: dict[str, int] = {}
    if root_ref:
        depths[root_ref] = 0
        queue: deque[str] = deque([root_ref])
        while queue:
            current = queue.popleft()
            next_depth = depths[current] + 1
            for neighbor in adjacency.get(current, []):
                if neighbor not in depths:
                    depths[neighbor] = next_depth
                    queue.append(neighbor)

    nodes: list[ComponentNode] = []
    for ref, comp in sorted(raw_components.items()):
        depth = depths.get(ref)
        if depth == 0:
            rel = "ROOT"
        elif depth == 1:
            rel = "DIRECT"
        elif depth is not None and depth >= 2:
            rel = "TRANSITIVE"
        else:
            rel = "UNREACHABLE"

        nodes.append(
            ComponentNode(
                bom_ref=ref,
                name=comp.get("name") or ref,
                version=comp.get("version"),
                purl=comp.get("purl"),
                github_repo=extract_github_repo(comp),
                relationship=rel,
                min_depth=depth,
            )
        )

    return nodes
