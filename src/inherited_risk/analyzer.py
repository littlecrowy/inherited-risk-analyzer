"""Inherited supply chain risk aggregation and report generation."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from statistics import mean
from typing import Any, Callable

from .registry_resolver import resolve_github_from_purl
from .risk_clients import ScorecardResult, fetch_osv_batch, fetch_scorecard
from .sbom_parser import ComponentNode, parse_cyclonedx_sbom


@dataclass(frozen=True)
class EvaluatedComponent:
    name: str
    version: str | None
    relationship: str
    min_depth: int | None
    purl: str | None
    github_repo: str | None
    scorecard_score: float | None
    scorecard_date: str | None
    weakest_checks: dict[str, int]
    osv_vuln_ids: list[str]
    scorecard_error: str | None = None


def _summarize_tier(items: list[EvaluatedComponent]) -> dict[str, Any]:
    scores = [c.scorecard_score for c in items if c.scorecard_score is not None]
    vuln_total = sum(len(c.osv_vuln_ids) for c in items)
    return {
        "component_count": len(items),
        "scored_count": len(scores),
        "mean_scorecard": round(mean(scores), 2) if scores else None,
        "min_scorecard": round(min(scores), 2) if scores else None,
        "total_osv_vulns": vuln_total,
    }


def analyze_sbom(
    sbom: dict[str, Any],
    scorecard_fetcher: Callable[[str], ScorecardResult] = fetch_scorecard,
    osv_fetcher: Callable[[list[str]], dict[str, list[str]]] = fetch_osv_batch,
    repo_resolver: Callable[[str], str | None] | None = resolve_github_from_purl,
) -> dict[str, Any]:
    """Evaluate direct vs. transitive (inherited) supply chain risk for a CycloneDX SBOM."""
    nodes: list[ComponentNode] = parse_cyclonedx_sbom(sbom)
    purls = [n.purl for n in nodes if n.purl and n.relationship != "ROOT"]
    osv_map = osv_fetcher(purls) if purls else {}

    scorecard_cache: dict[str, ScorecardResult] = {}
    repo_cache: dict[str, str | None] = {}
    evaluated: list[EvaluatedComponent] = []
    low_check_counter: Counter[str] = Counter()

    for node in nodes:
        if node.relationship == "ROOT":
            continue

        github_repo = node.github_repo
        if not github_repo and node.purl and repo_resolver is not None:
            if node.purl not in repo_cache:
                repo_cache[node.purl] = repo_resolver(node.purl)
            github_repo = repo_cache[node.purl]

        sc: ScorecardResult | None = None
        if github_repo:
            if github_repo not in scorecard_cache:
                scorecard_cache[github_repo] = scorecard_fetcher(github_repo)
            sc = scorecard_cache[github_repo]

        weakest: dict[str, int] = {}
        if sc and sc.checks:
            # Keep checks with valid non-negative scores <= 5 to surface real risk areas.
            weakest = {
                k: v
                for k, v in sorted(sc.checks.items(), key=lambda kv: kv[1])
                if 0 <= v <= 5
            }
            if node.relationship == "TRANSITIVE":
                for check_name in weakest:
                    low_check_counter[check_name] += 1

        evaluated.append(
            EvaluatedComponent(
                name=node.name,
                version=node.version,
                relationship=node.relationship,
                min_depth=node.min_depth,
                purl=node.purl,
                github_repo=github_repo,
                scorecard_score=sc.score if sc else None,
                scorecard_date=sc.date if sc else None,
                weakest_checks=weakest,
                osv_vuln_ids=osv_map.get(node.purl, []) if node.purl else [],
                scorecard_error=sc.error if sc else None,
            )
        )

    direct_items = [c for c in evaluated if c.relationship == "DIRECT"]
    transitive_items = [c for c in evaluated if c.relationship == "TRANSITIVE"]
    direct_summary = _summarize_tier(direct_items)
    transitive_summary = _summarize_tier(transitive_items)

    inherited_gap: float | None = None
    if (
        direct_summary["mean_scorecard"] is not None
        and transitive_summary["min_scorecard"] is not None
    ):
        inherited_gap = round(
            direct_summary["mean_scorecard"] - transitive_summary["min_scorecard"], 2
        )

    unscored_transitive_vulns = sum(
        len(c.osv_vuln_ids) for c in transitive_items if c.scorecard_score is None
    )

    root_name = ((sbom.get("metadata") or {}).get("component") or {}).get(
        "name", "unknown-app"
    )

    return {
        "application": root_name,
        "summary": {
            "direct": direct_summary,
            "transitive": transitive_summary,
            "inherited_risk_gap_mean_to_min": inherited_gap,
            "unscored_transitive_osv_vulns": unscored_transitive_vulns,
            "top_weak_transitive_checks": dict(low_check_counter.most_common(6)),
        },
        "components": [asdict(c) for c in evaluated],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render an analysis result dict into a concise Markdown report."""
    app = report["application"]
    d = report["summary"]["direct"]
    t = report["summary"]["transitive"]
    gap = report["summary"]["inherited_risk_gap_mean_to_min"]

    lines = [
        f"# Inherited Supply Chain Risk Report: `{app}`",
        "",
        "## Direct vs. Transitive (Inherited) Summary",
        "",
        "| Tier | Components | Scored | Mean Scorecard | Min Scorecard | Known OSV Vulns |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
        f"| Direct (depth = 1) | {d['component_count']} | {d['scored_count']} | {d['mean_scorecard'] if d['mean_scorecard'] is not None else 'N/A'} | {d['min_scorecard'] if d['min_scorecard'] is not None else 'N/A'} | {d['total_osv_vulns']} |",
        f"| Transitive (depth >= 2) | {t['component_count']} | {t['scored_count']} | {t['mean_scorecard'] if t['mean_scorecard'] is not None else 'N/A'} | {t['min_scorecard'] if t['min_scorecard'] is not None else 'N/A'} | {t['total_osv_vulns']} |",
        "",
        f"- **Inherited Risk Gap (Direct Mean - Transitive Min):** `{gap if gap is not None else 'N/A'}`",
        "",
        "## Component Breakdown",
        "",
        "| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |",
        "| --- | --- | --- | ---: | --- | ---: | ---: |",
    ]

    for comp in report["components"]:
        sc_str = (
            f"{comp['scorecard_score']:.1f}"
            if isinstance(comp["scorecard_score"], (int, float))
            else f"N/A ({comp['scorecard_error'] or 'no repo'})"
        )
        lines.append(
            f"| `{comp['name']}` | `{comp['version'] or '-'}` | {comp['relationship']} | "
            f"{comp['min_depth'] if comp['min_depth'] is not None else '-'} | "
            f"`{comp['github_repo'] or '-'}` | {sc_str} | {len(comp['osv_vuln_ids'])} |"
        )

    lines.append("")
    return "\n".join(lines)
