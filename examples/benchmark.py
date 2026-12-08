"""Cross-ecosystem benchmark comparing PyPI vs. npm inherited supply chain risk."""

from __future__ import annotations

import json
from pathlib import Path

from inherited_risk.analyzer import analyze_sbom, render_markdown_report


def run_benchmark() -> None:
    examples = Path(__file__).parent
    targets = [
        ("PyPI (Python Web)", examples / "sample_flask_sbom.json", examples / "sample_report.md"),
        ("npm (Node.js API)", examples / "sample_node_sbom.json", examples / "sample_node_report.md"),
    ]

    summary_rows: list[str] = []
    check_notes: list[str] = []

    for label, sbom_path, md_path in targets:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        report = analyze_sbom(sbom)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")

        s = report["summary"]
        d, t = s["direct"], s["transitive"]
        cov_pct = round(100 * t["scored_count"] / t["component_count"]) if t["component_count"] else 0
        summary_rows.append(
            f"| {label} | {d['component_count']} / {t['component_count']} | "
            f"{d['mean_scorecard']} / {t['mean_scorecard']} (min {t['min_scorecard']}) | "
            f"{t['scored_count']}/{t['component_count']} ({cov_pct}%) | "
            f"{d['total_osv_vulns']} / {t['total_osv_vulns']} | "
            f"{s['unscored_transitive_osv_vulns']} |"
        )
        weak = s.get("top_weak_transitive_checks") or {}
        weak_str = ", ".join(f"`{k}` ({v})" for k, v in weak.items()) or "none"
        check_notes.append(f"- **{label}** most frequent low-scoring transitive Scorecard checks (<= 5): {weak_str}")

    lines = [
        "# Cross-Ecosystem Inherited Supply Chain Risk Benchmark (PyPI vs. npm)",
        "",
        "All GitHub repository coordinates for the npm SBOM were resolved automatically from the live npm Registry API (zero hardcoded VCS URLs), then queried against live OpenSSF Scorecard and OSV.dev APIs.",
        "",
        "| Ecosystem | Direct / Transitive Deps | Direct Mean / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Direct / Transitive OSV Vulns | OSV Vulns in Unscored Transitive Deps |",
        "| --- | --- | --- | --- | --- | ---: |",
        *summary_rows,
        "",
        "## Recurring Weak Transitive Checks",
        "",
        *check_notes,
        "",
    ]

    out_path = examples / "ecosystem_comparison.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    run_benchmark()
