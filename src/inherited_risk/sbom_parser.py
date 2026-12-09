"""Order-independent CycloneDX SBOM dependency graph parser (including Syft output)."""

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
    classification_source: str = "unclassified"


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


def parse_gomod_direct_modules(gomod_text: str) -> set[str]:
    """Extract direct (non-'// indirect') module paths from a Go go.mod file."""
    direct: set[str] = set()
    in_require_block = False
    for raw_line in gomod_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and line == ")":
            in_require_block = False
            continue
        if line.startswith("require ") and "(" not in line:
            rest = line[len("require ") :].strip()
            if "// indirect" not in rest:
                parts = rest.split()
                if parts:
                    direct.add(parts[0])
            continue
        if in_require_block and "// indirect" not in line:
            parts = line.split()
            if parts:
                direct.add(parts[0])
    return direct


def parse_cyclonedx_sbom(
    sbom: dict[str, Any],
    direct_names: set[str] | None = None,
    root_component_name: str | None = None,
    root_purl: str | None = None,
    root_bom_ref: str | None = None,
) -> list[ComponentNode]:
    """Parse a CycloneDX JSON SBOM and classify dependencies via order-independent BFS.

    Supports four real-world SBOM topologies:
    1. Explicit root component override (``root_bom_ref``, ``root_purl``, or ``root_component_name``
       matched in ``components[]``) for directory scans where ``metadata.component`` is a synthetic path hash.
    2. Standard rooted CycloneDX where ``metadata.component.bom-ref`` appears in ``dependencies``.
    3. Syft directory scans where ``metadata.component`` is a synthetic directory ref omitted
       from ``dependencies`` (direct roots inferred as library nodes with in-degree 0).
    4. Flat SBOMs with an empty ``dependencies`` array (such as Syft Go scans), optionally
       classified using ``direct_names`` extracted from the ecosystem manifest (e.g. ``go.mod``).
    """
    metadata_comp = (sbom.get("metadata") or {}).get("component") or {}
    root_ref: str | None = metadata_comp.get("bom-ref") or metadata_comp.get("name")

    raw_components: dict[str, dict[str, Any]] = {}
    if root_ref:
        raw_components[root_ref] = metadata_comp

    library_refs: set[str] = set()
    for comp in sbom.get("components", []) or []:
        # Skip non-package file entries emitted by Syft (e.g., lockfile artifacts).
        if comp.get("type") == "file":
            continue
        ref = comp.get("bom-ref") or comp.get("name")
        if ref:
            raw_components[ref] = comp
            library_refs.add(ref)

    # Build full adjacency list first so array ordering never affects classification.
    adjacency: dict[str, list[str]] = {}
    in_degree: dict[str, int] = {ref: 0 for ref in library_refs}
    for dep_entry in sbom.get("dependencies", []) or []:
        src = dep_entry.get("ref")
        if not src:
            continue
        targets = dep_entry.get("dependsOn") or []
        adjacency.setdefault(src, []).extend(targets)
        for tgt in targets:
            if tgt in in_degree:
                in_degree[tgt] += 1

    depths: dict[str, int | None] = {}
    rel_map: dict[str, str] = {}
    source_map: dict[str, str] = {}
    explicit_root_ref: str | None = None
    if root_bom_ref is not None:
        if root_bom_ref not in library_refs:
            raise ValueError(f"Explicit root bom-ref '{root_bom_ref}' not found in SBOM components[].")
        if root_bom_ref not in adjacency:
            raise ValueError(f"Explicit root bom-ref '{root_bom_ref}' has no dependency edges in SBOM dependencies[].")
        explicit_root_ref = root_bom_ref
    elif root_purl is not None or root_component_name is not None:
        if root_purl is not None:
            field_label, selector = "root_purl", root_purl
            matches = sorted(ref for ref in library_refs if raw_components[ref].get("purl") == selector)
        else:
            field_label, selector = "root_component_name", root_component_name
            matches = sorted(ref for ref in library_refs if raw_components[ref].get("name") == selector)

        if not matches:
            raise ValueError(f"Explicit {field_label} '{selector}' not found in SBOM components[].")
        if len(matches) > 1:
            raise ValueError(
                f"Ambiguous {field_label} '{selector}' matched {len(matches)} components "
                f"({', '.join(matches)}); specify a unique --root-bom-ref or --root-purl."
            )
        if matches[0] not in adjacency:
            raise ValueError(
                f"Explicit {field_label} '{selector}' ({matches[0]}) has no dependency edges in SBOM dependencies[]."
            )
        explicit_root_ref = matches[0]

    if explicit_root_ref is not None:
        # Mode 1: Explicit target package root in unrooted Syft directory scan
        depths[explicit_root_ref] = 0
        rel_map[explicit_root_ref] = "ROOT"
        source_map[explicit_root_ref] = "explicit_root_bfs"
        if root_ref and root_ref != explicit_root_ref:
            depths[root_ref] = None
            rel_map[root_ref] = "UNKNOWN"
            source_map[root_ref] = "synthetic_directory_ignored"
        queue: deque[str] = deque([explicit_root_ref])
        while queue:
            current = queue.popleft()
            next_depth = (depths[current] or 0) + 1
            for neighbor in adjacency.get(current, []):
                if neighbor not in depths:
                    depths[neighbor] = next_depth
                    rel_map[neighbor] = "DIRECT" if next_depth == 1 else "TRANSITIVE"
                    source_map[neighbor] = "explicit_root_bfs"
                    queue.append(neighbor)
    elif root_ref and root_ref in adjacency:
        # Mode 2: Standard rooted CycloneDX graph
        depths[root_ref] = 0
        rel_map[root_ref] = "ROOT"
        source_map[root_ref] = "root"
        queue: deque[str] = deque([root_ref])
        while queue:
            current = queue.popleft()
            next_depth = (depths[current] or 0) + 1
            for neighbor in adjacency.get(current, []):
                if neighbor not in depths:
                    depths[neighbor] = next_depth
                    rel_map[neighbor] = "DIRECT" if next_depth == 1 else "TRANSITIVE"
                    source_map[neighbor] = "cyclonedx_root_bfs"
                    queue.append(neighbor)
    elif adjacency:
        # Mode 2: Syft directory scan (no root edge in dependencies[])
        if root_ref:
            depths[root_ref] = 0
            rel_map[root_ref] = "ROOT"
            source_map[root_ref] = "root"
        # Library nodes with in-degree 0 are top-level (DIRECT, depth=1)
        roots = [ref for ref, deg in in_degree.items() if deg == 0]
        queue = deque(roots)
        for r in roots:
            depths[r] = 1
            rel_map[r] = "DIRECT"
            source_map[r] = "in_degree_heuristic"
        while queue:
            current = queue.popleft()
            next_depth = (depths[current] or 0) + 1
            for neighbor in adjacency.get(current, []):
                if neighbor not in depths:
                    depths[neighbor] = next_depth
                    rel_map[neighbor] = "DIRECT" if next_depth == 1 else "TRANSITIVE"
                    source_map[neighbor] = "in_degree_heuristic"
                    queue.append(neighbor)
    elif direct_names is not None:
        # Mode 3: Flat SBOM (e.g., Syft Go scan) enriched with manifest direct set
        if root_ref:
            depths[root_ref] = 0
            rel_map[root_ref] = "ROOT"
            source_map[root_ref] = "root"
        for ref in library_refs:
            name = raw_components[ref].get("name") or ref
            if name in direct_names:
                depths[ref] = 1
                rel_map[ref] = "DIRECT"
            else:
                # Manifest '// indirect' indicates transitive, without guaranteeing exact depth 2.
                depths[ref] = None
                rel_map[ref] = "TRANSITIVE"
            source_map[ref] = "gomod_manifest_inference"
    else:
        if root_ref:
            depths[root_ref] = 0
            rel_map[root_ref] = "ROOT"
            source_map[root_ref] = "root"

    nodes: list[ComponentNode] = []
    for ref, comp in sorted(raw_components.items()):
        depth = depths.get(ref)
        rel = rel_map.get(ref, "UNREACHABLE")
        cls_source = source_map.get(ref, "unclassified")

        nodes.append(
            ComponentNode(
                bom_ref=ref,
                name=comp.get("name") or ref,
                version=comp.get("version"),
                purl=comp.get("purl"),
                github_repo=extract_github_repo(comp),
                relationship=rel,
                min_depth=depth,
                classification_source=cls_source,
            )
        )

    return nodes
