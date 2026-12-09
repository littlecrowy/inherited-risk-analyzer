"""Unit and offline-replay tests for GUAC v1.1.0 GraphQL ingestion reconciliation."""

from __future__ import annotations

import json
from pathlib import Path

from inherited_risk.guac_client import (
    normalize_cdx_for_guac,
    normalize_purl_coord,
    parse_guac_graphql_response,
    reconcile_sbom_vs_guac,
)

ROOT = Path(__file__).resolve().parent.parent


def test_normalize_purl_coord_handles_ecosystems_and_case() -> None:
    assert normalize_purl_coord("pkg:pypi/PyYAML@6.0.3") == "pypi:pyyaml@6.0.3"
    assert normalize_purl_coord("pkg:npm/%40babel/core@7.24.0") == "npm:@babel/core@7.24.0"
    assert (
        normalize_purl_coord("pkg:golang/github.com/ossf/scorecard@v5.0.0?type=module")
        == "golang:github.com/ossf/scorecard@v5.0.0"
    )


def test_normalize_cdx_for_guac_is_non_mutating() -> None:
    raw = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "dependencies": [{"ref": "app", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": []}],
    }
    normalized = normalize_cdx_for_guac(raw, target_spec_version="1.6", reverse_dependencies=True)
    assert raw["specVersion"] == "1.7"
    assert raw["dependencies"][0]["ref"] == "app"
    assert normalized["specVersion"] == "1.6"
    assert [d["ref"] for d in normalized["dependencies"]] == ["a", "app"]


def _pkg_node(ptype: str, ns: str, name: str, version: str) -> dict:
    return {
        "type": ptype,
        "namespaces": [{"namespace": ns, "names": [{"name": name, "versions": [{"version": version}]}]}],
    }


def test_reconcile_sbom_vs_guac_computes_overlap_and_diffs() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1.0.0", "purl": "pkg:npm/app@1.0.0"}},
        "components": [
            {"bom-ref": "a", "type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"},
            {"bom-ref": "b", "type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0"},
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}],
    }
    gql_payload = {
        "data": {
            "HasSBOM": [{"subject": _pkg_node("npm", "", "app", "1.0.0")}],
            "IsDependency": [
                {
                    "dependencyType": "DIRECT",
                    "package": _pkg_node("npm", "", "app", "1.0.0"),
                    "dependencyPackage": _pkg_node("npm", "", "a", "1.0.0"),
                },
                {
                    "dependencyType": "INDIRECT",
                    "package": _pkg_node("npm", "", "app", "1.0.0"),
                    "dependencyPackage": _pkg_node("npm", "", "b", "1.0.0"),
                },
            ],
        }
    }
    subjects, edges = parse_guac_graphql_response(gql_payload)
    rec = reconcile_sbom_vs_guac(sbom, subjects, edges)
    assert rec["guac_has_sbom_count"] == 1
    assert rec["guac_edges"]["by_type"] == {"DIRECT": 1, "INDIRECT": 1}
    assert rec["coordinate_overlap"] == 2
    assert rec["parser_only_coords"] == []
    assert rec["guac_only_coords"] == []


def test_saved_guac_reconciliation_snapshot_verifies_key_findings() -> None:
    snap_path = ROOT / "examples" / "guac_reconciliation_snapshot.json"
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    by_case = {c["case"]: c for c in snap["cases"]}

    # 1. Raw Syft 1.7 SBOM fails ingestion silently with 0 edges.
    raw_17 = by_case["axios_syft_raw_1_7"]["reconciliation"]
    assert raw_17["guac_has_sbom_count"] == 0
    assert raw_17["guac_edges"]["total_edges"] == 0

    # 2. Normalized 1.6 Syft SBOMs preserve all library package targets + 1 file entry.
    for key, expected_overlap in [("axios_syft_1_6", 26), ("darnit_syft_1_6", 124), ("scorecard_syft_1_6", 228)]:
        rec = by_case[key]["reconciliation"]
        assert rec["guac_has_sbom_count"] == 1
        assert rec["coordinate_overlap"] == expected_overlap
        assert rec["parser_only_coords"] == []

    # 3. Order sensitivity (#56): reversing dependencies[] collapses INDIRECT edges to 0.
    assert by_case["issue_56_minimal_first"]["reconciliation"]["guac_edges"]["by_type"] == {"DIRECT": 3, "INDIRECT": 2}
    assert by_case["issue_56_minimal_last"]["reconciliation"]["guac_edges"]["by_type"] == {"DIRECT": 3, "UNKNOWN": 3}
    assert by_case["axios_rooted_first"]["reconciliation"]["guac_edges"]["by_type"].get("INDIRECT", 0) == 9
    assert by_case["axios_rooted_last"]["reconciliation"]["guac_edges"]["by_type"].get("INDIRECT", 0) == 0
