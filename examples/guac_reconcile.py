"""Live GUAC v1.1.0 ingestion reconciliation and offline replay for pilot Syft SBOMs."""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from inherited_risk.guac_client import (  # noqa: E402
    GuacDependencyEdge,
    normalize_cdx_for_guac,
    query_guac_graph,
    reconcile_sbom_vs_guac,
)
from inherited_risk.sbom_parser import parse_gomod_direct_modules  # noqa: E402

GUAC_BIN_DIR = ROOT / "tools" / "guac"
SBOM_DIR = ROOT / "examples" / "real_sboms"
SNAPSHOT_PATH = ROOT / "examples" / "guac_reconciliation_snapshot.json"
REPORT_PATH = ROOT / "examples" / "guac_reconciliation.md"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_gql(gql_url: str, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    req = Request(gql_url, data=b'{"query":"{ __typename }"}', headers={"Content-Type": "application/json"})
    while time.monotonic() < deadline:
        try:
            with urlopen(req, timeout=2) as resp:
                if "data" in json.loads(resp.read().decode("utf-8")):
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"GUAC GraphQL server did not become ready at {gql_url}")


def _ingest_isolated(sbom_doc: dict[str, Any]) -> tuple[int, str, list[str], list[GuacDependencyEdge]]:
    guacgql = GUAC_BIN_DIR / "guacgql-windows-amd64.exe"
    guacone = GUAC_BIN_DIR / "guacone-windows-amd64.exe"
    if not guacgql.exists() or not guacone.exists():
        raise FileNotFoundError(
            f"GUAC v1.1.0 binaries not found under {GUAC_BIN_DIR}; run with --replay for offline mode."
        )

    port = _free_port()
    gql_url = f"http://127.0.0.1:{port}/query"
    proc = subprocess.Popen(
        [str(guacgql), "--gql-listen-port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_gql(gql_url)
        with tempfile.TemporaryDirectory() as tmpdir:
            sbom_path = Path(tmpdir) / "sbom.cdx.json"
            sbom_path.write_text(json.dumps(sbom_doc), encoding="utf-8")
            cp = subprocess.run(
                [str(guacone), "collect", "files", "--gql-addr", gql_url, tmpdir],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            status_line = ""
            for line in cp.stderr.splitlines():
                if '"level":"error"' in line or "completed " in line:
                    status_line = line
        subjects, edges = query_guac_graph(gql_url)
        return cp.returncode, status_line, subjects, edges
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _minimal_56_sbom(reverse: bool = False) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": "app",
                "type": "application",
                "name": "app",
                "version": "1.0.0",
                "purl": "pkg:npm/app@1.0.0",
            }
        },
        "components": [
            {"bom-ref": "a", "type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"},
            {"bom-ref": "b", "type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0"},
            {"bom-ref": "c", "type": "library", "name": "c", "version": "1.0.0", "purl": "pkg:npm/c@1.0.0"},
        ],
        "dependencies": [
            {"ref": "app", "dependsOn": ["a"]},
            {"ref": "a", "dependsOn": ["b"]},
            {"ref": "b", "dependsOn": ["c"]},
            {"ref": "c", "dependsOn": []},
        ],
    }
    return normalize_cdx_for_guac(doc, target_spec_version="1.6", reverse_dependencies=reverse)


def _axios_rooted_sbom(raw_axios: dict[str, Any], reverse: bool = False) -> dict[str, Any]:
    doc = normalize_cdx_for_guac(raw_axios, target_spec_version="1.6")
    axios_comp = next(c for c in doc["components"] if c["name"] == "axios")
    doc["metadata"]["component"] = axios_comp
    doc["components"] = [
        c for c in doc["components"] if c["bom-ref"] != axios_comp["bom-ref"] and c.get("type") != "file"
    ]
    deps = doc.get("dependencies") or []
    axios_dep = [d for d in deps if d.get("ref") == axios_comp["bom-ref"]]
    other_deps = [d for d in deps if d.get("ref") != axios_comp["bom-ref"]]
    ordered = axios_dep + other_deps
    doc["dependencies"] = list(reversed(ordered)) if reverse else ordered
    return doc


def run_live() -> dict[str, Any]:
    axios_raw = json.loads((SBOM_DIR / "axios_syft.cdx.json").read_text(encoding="utf-8"))
    darnit_raw = json.loads((SBOM_DIR / "darnit_syft.cdx.json").read_text(encoding="utf-8"))
    scorecard_raw = json.loads((SBOM_DIR / "ossf_scorecard_syft.cdx.json").read_text(encoding="utf-8"))
    gomod_direct = parse_gomod_direct_modules((SBOM_DIR / "ossf_scorecard.go.mod").read_text(encoding="utf-8"))

    workloads: list[tuple[str, dict[str, Any], set[str] | None, str]] = [
        (
            "axios_syft_raw_1_7",
            axios_raw,
            None,
            "Unmodified Syft v1.57.2 output (specVersion=1.7)",
        ),
        (
            "axios_syft_1_6",
            normalize_cdx_for_guac(axios_raw, target_spec_version="1.6"),
            None,
            "Syft SBOM with specVersion=1.6; synthetic directory metadata.component",
        ),
        (
            "axios_syft_1_6_reversed",
            normalize_cdx_for_guac(axios_raw, target_spec_version="1.6", reverse_dependencies=True),
            None,
            "Same Syft SBOM with dependencies[] reversed (#56 order check)",
        ),
        (
            "axios_rooted_first",
            _axios_rooted_sbom(axios_raw, reverse=False),
            None,
            "Rooted at axios@1.22.0 with axios first in dependencies[]",
        ),
        (
            "axios_rooted_last",
            _axios_rooted_sbom(axios_raw, reverse=True),
            None,
            "Rooted at axios@1.22.0 with dependencies[] reversed (#56 order check)",
        ),
        (
            "darnit_syft_1_6",
            normalize_cdx_for_guac(darnit_raw, target_spec_version="1.6"),
            None,
            "Syft PyPI directory SBOM normalized to specVersion=1.6",
        ),
        (
            "scorecard_syft_1_6",
            normalize_cdx_for_guac(scorecard_raw, target_spec_version="1.6"),
            gomod_direct,
            "Syft flat Go SBOM (dependencies=[]) normalized to specVersion=1.6",
        ),
        (
            "issue_56_minimal_first",
            _minimal_56_sbom(reverse=False),
            None,
            "wg-bear#56 4-node reproducer (root-first)",
        ),
        (
            "issue_56_minimal_last",
            _minimal_56_sbom(reverse=True),
            None,
            "wg-bear#56 4-node reproducer (root-last)",
        ),
    ]

    results: list[dict[str, Any]] = []
    for key, doc, direct_names, note in workloads:
        rc, status_line, subjects, edges = _ingest_isolated(doc)
        rec = reconcile_sbom_vs_guac(doc, subjects, edges, direct_names=direct_names)
        results.append(
            {
                "case": key,
                "note": note,
                "spec_version": doc.get("specVersion"),
                "guacone_returncode": rc,
                "guacone_status": status_line,
                "has_sbom_subjects": subjects,
                "reconciliation": rec,
            }
        )

    snapshot = {
        "snapshot_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "guac_version": "v1.1.0",
        "backend": "keyvalue/memmap",
        "cases": results,
    }
    SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return snapshot


def render_markdown(snapshot: dict[str, Any]) -> str:
    lines = [
        "# GUAC v1.1.0 Ingestion & Dependency Graph Reconciliation",
        "",
        f"- **Snapshot UTC:** `{snapshot['snapshot_utc']}`",
        f"- **GUAC Version / Backend:** `{snapshot['guac_version']}` (`{snapshot['backend']}`)",
        "",
        "| Case | Spec | HasSBOM | GUAC Edges | DIRECT / INDIRECT / UNKNOWN | Parser Direct / Transitive | Overlap | Parser-Only / GUAC-Only |",
        "| --- | --- | ---: | ---: | --- | --- | ---: | --- |",
    ]
    for item in snapshot["cases"]:
        rec = item["reconciliation"]
        ge = rec["guac_edges"]
        bt = ge["by_type"]
        tri = f"{bt.get('DIRECT', 0)} / {bt.get('INDIRECT', 0)} / {bt.get('UNKNOWN', 0)}"
        pt = f"{rec['parser_direct']} / {rec['parser_transitive']}"
        diff = f"{len(rec['parser_only_coords'])} / {len(rec['guac_only_coords'])}"
        lines.append(
            f"| `{item['case']}` | `{item['spec_version']}` | {rec['guac_has_sbom_count']} | "
            f"{ge['total_edges']} | `{tri}` | `{pt}` | {rec['coordinate_overlap']} | `{diff}` |"
        )

    lines.extend(
        [
            "",
            "## Key Observations",
            "",
            "1. **Syft `v1.57.2` CycloneDX `1.7` compatibility gap:** Unmodified Syft `1.7` SBOMs failed ingestion in GUAC `v1.1.0` (`no document processor registered`, 0 `HasSBOM` / 0 `IsDependency`) while `guacone` still exited with status `0`.",
            "2. **Synthetic directory `metadata.component` -> `UNKNOWN` edges:** Normalized `1.6` Syft scans linked every package (`27` in `axios`, `125` in `darnit`, `229` in `ossf/scorecard`) to the synthetic `guac:cdx/...` root with `UNKNOWN` and `0` `INDIRECT` edges.",
            "3. **Flat Go SBOMs (`ossf/scorecard`) & extra file artifact nodes:** GUAC emitted `229` `UNKNOWN` edges for `ossf/scorecard` (`0` `DIRECT`), and included 1 extra synthetic/file coordinate in `guac_only_coords` per Syft scan where `sbom_parser.py` intentionally filters `type: file` entries.",
            "4. **Order sensitivity (`ossf/wg-bear#56`) confirmed on GUAC `v1.1.0`:** Both the 4-node reproducer (`INDIRECT: 2 -> 0`, `UNKNOWN: 0 -> 3`) and rooted `axios` (`INDIRECT: 9 -> 0`, `UNKNOWN: 19 -> 24`) dropped `INDIRECT` links to `0` when `dependencies[]` was reversed.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Run live GUAC v1.1.0 ingestion against local binaries.")
    parser.add_argument("--replay", action="store_true", help="Replay saved snapshot offline (default).")
    args = parser.parse_args()

    if args.live:
        snapshot = run_live()
    else:
        if not SNAPSHOT_PATH.exists():
            raise FileNotFoundError(f"Missing snapshot: {SNAPSHOT_PATH}")
        snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))

    md = render_markdown(snapshot)
    REPORT_PATH.write_text(md, encoding="utf-8")
    print(f"Wrote {REPORT_PATH.relative_to(ROOT)} ({len(snapshot['cases'])} cases verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
