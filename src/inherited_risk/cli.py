"""Command-line interface for inherited-risk-analyzer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import analyze_sbom, render_markdown_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure direct vs. inherited (transitive) supply chain risk from a CycloneDX SBOM."
    )
    parser.add_argument("sbom", type=Path, help="Path to CycloneDX JSON SBOM file.")
    parser.add_argument(
        "--json-out", type=Path, default=None, help="Optional path to write JSON report."
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Optional path to write Markdown report.",
    )
    parser.add_argument(
        "--root-name",
        default=None,
        help="Optional component name in SBOM components[] to treat as ROOT (depth=0).",
    )
    parser.add_argument(
        "--root-purl",
        default=None,
        help="Optional component PURL in SBOM components[] to treat as ROOT (depth=0).",
    )
    parser.add_argument(
        "--root-bom-ref",
        default=None,
        help="Optional component bom-ref in SBOM components[] to treat as ROOT (depth=0).",
    )
    args = parser.parse_args(argv)

    sbom_data = json.loads(args.sbom.read_text(encoding="utf-8"))
    report = analyze_sbom(
        sbom_data,
        root_component_name=args.root_name,
        root_purl=args.root_purl,
        root_bom_ref=args.root_bom_ref,
    )
    md = render_markdown_report(report)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")
    else:
        print(md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
