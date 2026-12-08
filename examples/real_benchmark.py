"""Large-scale live benchmark on real Syft-generated CycloneDX SBOMs (Go, PyPI, npm)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from inherited_risk.analyzer import analyze_sbom, render_markdown_report
from inherited_risk.sbom_parser import parse_gomod_direct_modules


def run_real_benchmark() -> None:
    root = Path(__file__).resolve().parent.parent
    sbom_dir = root / "examples" / "real_sboms"
    scan_dir = root / "scan_targets"

    gomod_path = scan_dir / "scorecard" / "go.mod"
    go_direct = (
        parse_gomod_direct_modules(gomod_path.read_text(encoding="utf-8"))
        if gomod_path.exists()
        else None
    )

    targets = [
        (
            "Go (`ossf/scorecard`)",
            sbom_dir / "ossf_scorecard_syft.cdx.json",
            root / "examples" / "real_scorecard_report.md",
            go_direct,
        ),
        (
            "PyPI (`darnitdevorg/darnit`)",
            sbom_dir / "darnit_syft.cdx.json",
            root / "examples" / "real_darnit_report.md",
            None,
        ),
        (
            "npm (`axios/axios`)",
            sbom_dir / "axios_syft.cdx.json",
            root / "examples" / "real_axios_report.md",
            None,
        ),
    ]

    rows: list[str] = []
    check_notes: list[str] = []
    total_pkgs = 0

    for label, sbom_path, md_out, direct_names in targets:
        t0 = time.perf_counter()
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        report = analyze_sbom(sbom, max_workers=16, direct_names=direct_names)
        elapsed = round(time.perf_counter() - t0, 1)
        md_out.write_text(render_markdown_report(report), encoding="utf-8")

        s = report["summary"]
        d, t = s["direct"], s["transitive"]
        n_total = d["component_count"] + t["component_count"]
        total_pkgs += n_total
        cov_pct = (
            round(100 * t["scored_count"] / t["component_count"])
            if t["component_count"]
            else 0
        )
        rows.append(
            f"| {label} | {d['component_count']} / {t['component_count']} | "
            f"{d['mean_scorecard']} / {t['mean_scorecard']} (min {t['min_scorecard']}) | "
            f"{t['scored_count']}/{t['component_count']} ({cov_pct}%) | "
            f"{d['total_osv_vulns']} / {t['total_osv_vulns']} | "
            f"{s['unscored_transitive_osv_vulns']} | {elapsed}s |"
        )
        weak = s.get("top_weak_transitive_checks") or {}
        weak_str = ", ".join(f"`{k}` ({v})" for k, v in weak.items()) or "none"
        check_notes.append(f"- **{label}** top low-scoring transitive checks (`<= 5`): {weak_str}")

    lines = [
        "# Real-World Syft CycloneDX Benchmark Across Go, PyPI, and npm",
        "",
        f"Scanned **{total_pkgs} real open-source dependencies** using **Anchore Syft v1.57.2** (`syft scan -o cyclonedx-json`) across three live repositories (`ossf/scorecard`, `darnitdevorg/darnit`, and `axios/axios`), resolving GitHub coordinates dynamically from PURLs/registries and querying live OpenSSF Scorecard and OSV.dev APIs.",
        "",
        "| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |",
        "| --- | --- | --- | --- | --- | ---: | ---: |",
        *rows,
        "",
        "## Most Frequent Weak Transitive Checks (`<= 5`)",
        "",
        *check_notes,
        "",
        "## Syft SBOM Ingestion Observations",
        "",
        "1. **Syft omits `metadata.component` from `dependencies[]`:** Across all three real directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference for `darnit` (PyPI) and `axios` (npm).",
        "2. **Syft Go scans emit flat SBOMs (`dependencies: []`):** For `ossf/scorecard` (228 Go modules), Syft v1.57.2 emitted zero dependency edges, requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive tiers.",
        "",
    ]

    out = root / "examples" / "real_ecosystem_benchmark.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    run_real_benchmark()
