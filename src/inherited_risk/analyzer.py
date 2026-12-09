"""Inherited supply chain risk aggregation and report generation."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from statistics import mean
from typing import Any, Callable

from .registry_resolver import resolve_github_from_purl
from .risk_clients import (
    OsvQueryResult,
    ScorecardResult,
    fetch_osv_batch,
    fetch_scorecard,
)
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
    osv_status: str = "OK"  # "OK", "ERROR", or "SKIPPED"
    osv_error: str | None = None
    scorecard_error: str | None = None
    classification_source: str = "unclassified"


def compute_sensitivity_bounds(items: list[EvaluatedComponent]) -> dict[str, Any]:
    """Compute worst-case (unscored=0) and best-case (unscored=10) Scorecard mean bounds."""
    n = len(items)
    scores = [c.scorecard_score for c in items if c.scorecard_score is not None]
    k = len(scores)
    if n == 0:
        return {
            "component_count": 0,
            "scored_count": 0,
            "coverage_rate": 0.0,
            "observed_mean": None,
            "lower_bound_mean": None,
            "upper_bound_mean": None,
        }
    total_observed = sum(scores)
    missing = n - k
    return {
        "component_count": n,
        "scored_count": k,
        "coverage_rate": round(k / n, 3),
        "observed_mean": round(total_observed / k, 2) if k else None,
        "lower_bound_mean": round(total_observed / n, 2),
        "upper_bound_mean": round((total_observed + 10.0 * missing) / n, 2),
    }


def _summarize_tier(items: list[EvaluatedComponent]) -> dict[str, Any]:
    scores = [c.scorecard_score for c in items if c.scorecard_score is not None]
    osv_checked = [c for c in items if c.osv_status == "OK"]
    osv_errors = [c for c in items if c.osv_status == "ERROR"]
    vuln_total = sum(len(c.osv_vuln_ids) for c in osv_checked)
    return {
        "component_count": len(items),
        "scored_count": len(scores),
        "mean_scorecard": round(mean(scores), 2) if scores else None,
        "min_scorecard": round(min(scores), 2) if scores else None,
        "osv_checked_count": len(osv_checked),
        "osv_error_count": len(osv_errors),
        "total_osv_vulns": vuln_total,
    }


def _normalize_osv_entry(
    purl: str | None, raw_entry: OsvQueryResult | list[str] | None
) -> tuple[str, list[str], str | None]:
    if not purl:
        return ("SKIPPED", [], None)
    if isinstance(raw_entry, OsvQueryResult):
        return (raw_entry.status, list(raw_entry.vuln_ids), raw_entry.error)
    if isinstance(raw_entry, list):
        return ("OK", list(raw_entry), None)
    return ("ERROR", [], "missing OSV result")


def analyze_sbom(
    sbom: dict[str, Any],
    scorecard_fetcher: Callable[[str], ScorecardResult] = fetch_scorecard,
    osv_fetcher: Callable[
        [list[str]], dict[str, OsvQueryResult] | dict[str, list[str]]
    ] = fetch_osv_batch,
    repo_resolver: Callable[[str], str | None] | None = resolve_github_from_purl,
    max_workers: int = 12,
    direct_names: set[str] | None = None,
    application_name: str | None = None,
    root_component_name: str | None = None,
    root_purl: str | None = None,
    root_bom_ref: str | None = None,
) -> dict[str, Any]:
    """Evaluate direct vs. transitive (inherited) supply chain risk for a CycloneDX SBOM."""
    nodes: list[ComponentNode] = parse_cyclonedx_sbom(
        sbom,
        direct_names=direct_names,
        root_component_name=root_component_name,
        root_purl=root_purl,
        root_bom_ref=root_bom_ref,
    )
    root_nodes = [n for n in nodes if n.relationship == "ROOT"]
    dep_nodes = [n for n in nodes if n.relationship not in {"ROOT", "UNKNOWN"}]
    eval_nodes = [
        *[n for n in root_nodes if n.purl or n.github_repo or n.classification_source == "explicit_root_bfs"],
        *dep_nodes,
    ]
    purls = [n.purl for n in eval_nodes if n.purl]
    osv_map = osv_fetcher(purls) if purls else {}

    # 1. Resolve missing GitHub repos from PURLs concurrently.
    purls_to_resolve = sorted(
        {n.purl for n in eval_nodes if not n.github_repo and n.purl}
    )
    repo_cache: dict[str, str | None] = {}
    if purls_to_resolve and repo_resolver is not None:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            resolved_vals = list(pool.map(repo_resolver, purls_to_resolve))
        repo_cache = dict(zip(purls_to_resolve, resolved_vals))

    node_repos: dict[str, str | None] = {}
    for node in eval_nodes:
        node_repos[node.bom_ref] = node.github_repo or (
            repo_cache.get(node.purl) if node.purl else None
        )

    # 2. Fetch OpenSSF Scorecard results concurrently for all unique GitHub repos.
    unique_repos = sorted({r for r in node_repos.values() if r})
    scorecard_cache: dict[str, ScorecardResult] = {}
    if unique_repos:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            sc_results = list(pool.map(scorecard_fetcher, unique_repos))
        scorecard_cache = dict(zip(unique_repos, sc_results))

    evaluated: list[EvaluatedComponent] = []
    low_check_counter: Counter[str] = Counter()

    for node in dep_nodes:
        github_repo = node_repos[node.bom_ref]
        sc = scorecard_cache.get(github_repo) if github_repo else None

        weakest: dict[str, int] = {}
        if sc and sc.checks:
            weakest = {
                k: v
                for k, v in sorted(sc.checks.items(), key=lambda kv: kv[1])
                if 0 <= v <= 5
            }
            if node.relationship == "TRANSITIVE":
                for check_name in weakest:
                    low_check_counter[check_name] += 1

        osv_status, osv_vulns, osv_error = _normalize_osv_entry(
            node.purl, osv_map.get(node.purl) if node.purl else None
        )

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
                osv_vuln_ids=osv_vulns,
                osv_status=osv_status,
                osv_error=osv_error,
                scorecard_error=sc.error if sc else None,
                classification_source=node.classification_source,
            )
        )

    direct_items = [c for c in evaluated if c.relationship == "DIRECT"]
    transitive_items = [c for c in evaluated if c.relationship == "TRANSITIVE"]
    unreachable_items = [c for c in evaluated if c.relationship == "UNREACHABLE"]
    direct_summary = _summarize_tier(direct_items)
    transitive_summary = _summarize_tier(transitive_items)
    direct_bounds = compute_sensitivity_bounds(direct_items)
    transitive_bounds = compute_sensitivity_bounds(transitive_items)
    drop_robust: bool | None = None
    if (
        direct_bounds["lower_bound_mean"] is not None
        and transitive_bounds["upper_bound_mean"] is not None
    ):
        drop_robust = (
            direct_bounds["lower_bound_mean"] > transitive_bounds["upper_bound_mean"]
        )

    inherited_gap: float | None = None
    if (
        direct_summary["mean_scorecard"] is not None
        and transitive_summary["min_scorecard"] is not None
    ):
        inherited_gap = round(
            direct_summary["mean_scorecard"] - transitive_summary["min_scorecard"], 2
        )

    unscored_transitive_vulns = sum(
        len(c.osv_vuln_ids)
        for c in transitive_items
        if c.scorecard_score is None and c.osv_status == "OK"
    )

    root_summary: dict[str, Any] | None = None
    real_roots = [
        n
        for n in root_nodes
        if n.purl or n.github_repo or n.classification_source == "explicit_root_bfs"
    ]
    if real_roots:
        rnode = real_roots[0]
        r_repo = node_repos.get(rnode.bom_ref)
        r_sc = scorecard_cache.get(r_repo) if r_repo else None
        r_osv_status, r_osv_vulns, _ = _normalize_osv_entry(
            rnode.purl, osv_map.get(rnode.purl) if rnode.purl else None
        )
        root_summary = {
            "name": rnode.name,
            "version": rnode.version,
            "purl": rnode.purl,
            "github_repo": r_repo,
            "scorecard_score": r_sc.score if r_sc else None,
            "osv_status": r_osv_status,
            "osv_vuln_count": len(r_osv_vulns),
            "classification_source": rnode.classification_source,
        }

    root_vs_transitive_robust: bool | None = None
    if (
        root_summary is not None
        and root_summary["scorecard_score"] is not None
        and transitive_bounds["upper_bound_mean"] is not None
    ):
        root_vs_transitive_robust = (
            root_summary["scorecard_score"] > transitive_bounds["upper_bound_mean"]
        )

    root_name = application_name or (
        root_summary["name"]
        if root_summary is not None
        else ((sbom.get("metadata") or {}).get("component") or {}).get("name", "unknown-app")
    )

    return {
        "application": root_name,
        "summary": {
            "root": root_summary,
            "direct": direct_summary,
            "transitive": transitive_summary,
            "unreachable_count": len(unreachable_items),
            "inherited_risk_gap_mean_to_min": inherited_gap,
            "unscored_transitive_osv_vulns": unscored_transitive_vulns,
            "top_weak_transitive_checks": dict(low_check_counter.most_common(6)),
            "sensitivity": {
                "direct": direct_bounds,
                "transitive": transitive_bounds,
                "drop_robust_to_missingness": drop_robust,
                "root_vs_transitive_robust": root_vs_transitive_robust,
            },
        },
        "components": [asdict(c) for c in evaluated],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render an analysis result dict into a concise Markdown report."""
    app = report["application"]
    root_info = report["summary"].get("root")
    d = report["summary"]["direct"]
    t = report["summary"]["transitive"]
    gap = report["summary"]["inherited_risk_gap_mean_to_min"]

    lines = [
        f"# Inherited Supply Chain Risk Report: `{app}`",
        "",
        "## Direct vs. Transitive (Inherited) Summary",
        "",
    ]
    if root_info:
        r_sc = (
            f"{root_info['scorecard_score']:.2f}"
            if isinstance(root_info.get("scorecard_score"), (int, float))
            else "N/A"
        )
        lines.extend([
            f"- **Root Project (`depth = 0`):** `{root_info['name']}` (repo: `{root_info.get('github_repo') or '-'}`, Scorecard: `{r_sc}`, OSV vulns: `{root_info.get('osv_vuln_count', 0)}`)",
            "",
        ])
    lines.extend([
        "| Tier | Components | Scorecard Coverage | Mean Scorecard | Min Scorecard | OSV Coverage | Known OSV Vulns |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Direct (depth = 1) | {d['component_count']} | {d['scored_count']}/{d['component_count']} | {d['mean_scorecard'] if d['mean_scorecard'] is not None else 'N/A'} | {d['min_scorecard'] if d['min_scorecard'] is not None else 'N/A'} | {d['osv_checked_count']}/{d['component_count']} | {d['total_osv_vulns']} |",
        f"| Transitive (depth >= 2) | {t['component_count']} | {t['scored_count']}/{t['component_count']} | {t['mean_scorecard'] if t['mean_scorecard'] is not None else 'N/A'} | {t['min_scorecard'] if t['min_scorecard'] is not None else 'N/A'} | {t['osv_checked_count']}/{t['component_count']} | {t['total_osv_vulns']} |",
        "",
        f"- **Inherited Risk Gap (Direct Mean - Transitive Min):** `{gap if gap is not None else 'N/A'}`",
    ])
    sens = report["summary"].get("sensitivity") or {}
    db = sens.get("direct") or {}
    tb = sens.get("transitive") or {}
    if db.get("lower_bound_mean") is not None and tb.get("lower_bound_mean") is not None:
        root_rob = sens.get("root_vs_transitive_robust")
        extra = f"; Root vs. Transitive drop robust: `{root_rob}`" if root_rob is not None else ""
        lines.append(
            f"- **Scorecard Missing-Data Sensitivity Bounds (`[0, 10]`):** Direct `[{db['lower_bound_mean']}, {db['upper_bound_mean']}]` vs. Transitive `[{tb['lower_bound_mean']}, {tb['upper_bound_mean']}]` (Direct vs. Transitive drop robust: `{sens.get('drop_robust_to_missingness')}`{extra})"
        )
    lines.extend([
        "",
        "## Component Breakdown",
        "",
        "| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |",
        "| --- | --- | --- | ---: | --- | ---: | ---: |",
    ])

    for comp in report["components"]:
        sc_str = (
            f"{comp['scorecard_score']:.1f}"
            if isinstance(comp["scorecard_score"], (int, float))
            else f"N/A ({comp['scorecard_error'] or 'no repo'})"
        )
        osv_status = comp.get("osv_status", "OK")
        if osv_status == "ERROR":
            osv_str = f"ERROR ({comp.get('osv_error') or 'query failed'})"
        elif osv_status == "SKIPPED":
            osv_str = "SKIPPED (no purl)"
        else:
            osv_str = str(len(comp["osv_vuln_ids"]))
        lines.append(
            f"| `{comp['name']}` | `{comp['version'] or '-'}` | {comp['relationship']} | "
            f"{comp['min_depth'] if comp['min_depth'] is not None else '-'} | "
            f"`{comp['github_repo'] or '-'}` | {sc_str} | {osv_str} |"
        )

    lines.append("")
    return "\n".join(lines)
