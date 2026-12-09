"""Lightweight stdlib client and CycloneDX reconciliation helpers for GUAC v1.1.0 GraphQL."""

from __future__ import annotations

import copy
import json
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote
from urllib.request import Request, urlopen

from .sbom_parser import ComponentNode, parse_cyclonedx_sbom

GUAC_GRAPH_QUERY = """
{
  HasSBOM(hasSBOMSpec: {}) {
    subject {
      ... on Package {
        type
        namespaces {
          namespace
          names {
            name
            versions {
              version
            }
          }
        }
      }
      ... on Artifact {
        algorithm
        digest
      }
    }
  }
  IsDependency(isDependencySpec: {}) {
    dependencyType
    package {
      type
      namespaces {
        namespace
        names {
          name
          versions {
            version
          }
        }
      }
    }
    dependencyPackage {
      type
      namespaces {
        namespace
        names {
          name
          versions {
            version
          }
        }
      }
    }
  }
}
""".strip()


@dataclass(frozen=True)
class GuacDependencyEdge:
    """Normalized GUAC IsDependency edge."""

    source_pkg: str
    target_pkg: str
    dependency_type: str  # "DIRECT", "INDIRECT", or "UNKNOWN"


def _format_guac_package(pkg: dict[str, Any]) -> str:
    """Format a GUAC GraphQL Package tree into a canonical pkg-coordinate string."""
    ptype = (pkg.get("type") or "").lower()
    namespaces = pkg.get("namespaces") or []
    if not namespaces:
        return ptype
    ns_obj = namespaces[0]
    ns = unquote(ns_obj.get("namespace") or "").strip("/").lower()
    names = ns_obj.get("names") or []
    name = unquote(names[0].get("name") or "").lower() if names else ""
    versions = (names[0].get("versions") or []) if names else []
    ver = unquote(versions[0].get("version") or "") if versions else ""
    coord = f"{ns}/{name}" if ns else name
    return f"{ptype}:{coord}@{ver}" if ver else f"{ptype}:{coord}"


def normalize_purl_coord(purl: str | None) -> str | None:
    """Normalize a CycloneDX PURL into the same canonical coordinate format as GUAC packages."""
    if not purl or not purl.startswith("pkg:"):
        return None
    body = purl[len("pkg:") :].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    ptype, rest = body.split("/", 1)
    ver = ""
    if "@" in rest:
        coord, ver = rest.rsplit("@", 1)
    else:
        coord = rest
    coord_norm = "/".join(unquote(seg).lower() for seg in coord.split("/") if seg)
    ver_norm = unquote(ver)
    return f"{ptype.lower()}:{coord_norm}@{ver_norm}" if ver_norm else f"{ptype.lower()}:{coord_norm}"


def normalize_cdx_for_guac(
    sbom: dict[str, Any],
    *,
    target_spec_version: str = "1.6",
    reverse_dependencies: bool = False,
) -> dict[str, Any]:
    """Prepare a CycloneDX JSON document for GUAC ingestion without mutating the input."""
    out = copy.deepcopy(sbom)
    if target_spec_version and out.get("specVersion") != target_spec_version:
        out["specVersion"] = target_spec_version
    if reverse_dependencies and isinstance(out.get("dependencies"), list):
        out["dependencies"] = list(reversed(out["dependencies"]))
    return out


def parse_guac_graphql_response(payload: dict[str, Any]) -> tuple[list[str], list[GuacDependencyEdge]]:
    """Extract HasSBOM subjects and IsDependency edges from a GUAC GraphQL response payload."""
    if payload.get("errors"):
        raise RuntimeError(f"GUAC GraphQL error: {payload['errors']}")
    data = payload.get("data") or {}

    subjects: list[str] = []
    for item in data.get("HasSBOM") or []:
        subj = item.get("subject") or {}
        if "type" in subj:
            subjects.append(_format_guac_package(subj))
        elif "digest" in subj:
            subjects.append(f"{subj.get('algorithm', 'art')}:{subj['digest']}")

    edges: list[GuacDependencyEdge] = []
    for edge in data.get("IsDependency") or []:
        src = _format_guac_package(edge.get("package") or {})
        tgt = _format_guac_package(edge.get("dependencyPackage") or {})
        dtype = str(edge.get("dependencyType") or "UNKNOWN")
        edges.append(GuacDependencyEdge(source_pkg=src, target_pkg=tgt, dependency_type=dtype))

    return subjects, edges


def query_guac_graph(gql_url: str, timeout: float = 15.0) -> tuple[list[str], list[GuacDependencyEdge]]:
    """Query HasSBOM and IsDependency from a running GUAC GraphQL endpoint."""
    body = json.dumps({"query": GUAC_GRAPH_QUERY}).encode("utf-8")
    req = Request(gql_url, data=body, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return parse_guac_graphql_response(payload)


def summarize_guac_edges(edges: list[GuacDependencyEdge]) -> dict[str, Any]:
    """Summarize GUAC IsDependency edge counts and unique endpoints."""
    by_type = dict(Counter(e.dependency_type for e in edges))
    return {
        "total_edges": len(edges),
        "by_type": by_type,
        "unique_sources": len({e.source_pkg for e in edges}),
        "unique_targets": len({e.target_pkg for e in edges}),
    }


def reconcile_sbom_vs_guac(
    sbom: dict[str, Any],
    has_sbom_subjects: list[str],
    edges: list[GuacDependencyEdge],
    *,
    direct_names: set[str] | None = None,
) -> dict[str, Any]:
    """Compare order-independent Python CycloneDX parsing against GUAC IsDependency output."""
    nodes: list[ComponentNode] = parse_cyclonedx_sbom(sbom, direct_names=direct_names)
    dep_nodes = [n for n in nodes if n.relationship in {"DIRECT", "TRANSITIVE"}]
    parser_coords = {c for n in dep_nodes if (c := normalize_purl_coord(n.purl))}

    guac_summary = summarize_guac_edges(edges)
    guac_targets = {e.target_pkg for e in edges if not e.target_pkg.startswith("guac:cdx/")}

    matched_coords = parser_coords & guac_targets
    parser_only = sorted(parser_coords - guac_targets)
    guac_only = sorted(guac_targets - parser_coords)

    return {
        "parser_total_deps": len(dep_nodes),
        "parser_direct": sum(1 for n in dep_nodes if n.relationship == "DIRECT"),
        "parser_transitive": sum(1 for n in dep_nodes if n.relationship == "TRANSITIVE"),
        "parser_classification_source": dep_nodes[0].classification_source if dep_nodes else "none",
        "guac_has_sbom_count": len(has_sbom_subjects),
        "guac_edges": guac_summary,
        "coordinate_overlap": len(matched_coords),
        "parser_only_coords": parser_only,
        "guac_only_coords": guac_only,
    }
