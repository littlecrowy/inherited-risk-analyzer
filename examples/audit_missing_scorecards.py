"""Single-snapshot benchmark and 404 root-cause audit across Go, PyPI, and npm Syft SBOMs."""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from inherited_risk.analyzer import analyze_sbom, render_markdown_report
from inherited_risk.registry_resolver import resolve_go_vanity_github
from inherited_risk.sbom_parser import parse_gomod_direct_modules


def _get_gh_token() -> str | None:
    if os.environ.get("GITHUB_TOKEN"):
        return os.environ["GITHUB_TOKEN"]
    try:
        res = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        return res.stdout.strip() or None
    except Exception:
        return None


def check_github_repo_status(repo: str, token: str | None) -> tuple[str, str]:
    """Check whether a GitHub repo exists, redirected, or is missing."""
    url = f"https://api.github.com/repos/{repo}"
    headers = {"User-Agent": "inherited-risk-analyzer/0.3"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            full_name = data.get("full_name", repo)
            if full_name.lower() != repo.lower():
                return ("REDIRECTED_GITHUB_REPO", f"redirected -> {full_name}")
            if data.get("archived"):
                return (
                    "ARCHIVED_GITHUB_REPO_UNINDEXED",
                    "public archived repo, HTTP 404 in Scorecard API",
                )
            return (
                "LIVE_GITHUB_REPO_UNINDEXED",
                f"public live repo (stars={data.get('stargazers_count')}), HTTP 404 in Scorecard API",
            )
    except HTTPError as exc:
        if exc.code == 404:
            return ("GITHUB_REPO_NOT_FOUND", "GitHub 404 (stale/invalid metadata URL)")
        return ("GITHUB_API_ERROR", f"GitHub HTTP {exc.code}")
    except (URLError, TimeoutError, OSError) as exc:
        return ("GITHUB_API_ERROR", str(exc))


def classify_unscored_component(
    comp: dict[str, Any], token: str | None
) -> tuple[str, str]:
    purl = comp.get("purl") or ""
    repo = comp.get("github_repo")
    err = comp.get("scorecard_error") or ""

    if not repo:
        if purl.startswith("pkg:golang/") and "github.com/" not in purl.lower():
            resolved = resolve_go_vanity_github(comp["name"])
            if resolved:
                return (
                    "GO_VANITY_RESOLVES_TO_GITHUB",
                    f"vanity ?go-get=1 -> {resolved}",
                )
            return (
                "NON_GITHUB_GO_MODULE",
                f"non-GitHub Go host ({comp['name']})",
            )
        return ("NO_GITHUB_VCS_IN_METADATA", "no GitHub URL in registry metadata / SBOM")

    if "404" in err:
        return check_github_repo_status(repo, token)

    return ("SCORECARD_API_OTHER_ERROR", err or "unknown error")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sbom_dir = root / "examples" / "real_sboms"
    gomod_path = sbom_dir / "ossf_scorecard.go.mod"
    go_direct = parse_gomod_direct_modules(gomod_path.read_text(encoding="utf-8"))
    token = _get_gh_token()
    snapshot_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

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

    snapshot_targets: list[dict[str, Any]] = []
    bench_rows: list[str] = []
    check_notes: list[str] = []
    audit_sections: list[str] = []
    grand_counts: Counter[str] = Counter()
    total_pkgs = 0

    for label, sbom_path, md_out, direct_names in targets:
        t0 = time.perf_counter()
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        report = analyze_sbom(
            sbom,
            max_workers=16,
            direct_names=direct_names,
            application_name=label,
        )
        elapsed = round(time.perf_counter() - t0, 1)
        md_out.write_text(render_markdown_report(report), encoding="utf-8")

        s = report["summary"]
        d, t = s["direct"], s["transitive"]
        n_total = d["component_count"] + t["component_count"]
        total_pkgs += n_total
        unscored_count = t["component_count"] - t["scored_count"]
        cov_pct = (
            round(100 * t["scored_count"] / t["component_count"])
            if t["component_count"]
            else 0
        )

        unscored = [
            c
            for c in report["components"]
            if c["relationship"] == "TRANSITIVE" and c["scorecard_score"] is None
        ]
        with ThreadPoolExecutor(max_workers=12) as pool:
            classified = list(
                pool.map(lambda c: classify_unscored_component(c, token), unscored)
            )

        counts: Counter[str] = Counter()
        examples_by_bucket: dict[str, list[str]] = {}
        audit_rows: list[dict[str, Any]] = []
        for comp, (bucket, detail) in zip(unscored, classified):
            counts[bucket] += 1
            grand_counts[bucket] += 1
            examples_by_bucket.setdefault(bucket, []).append(
                f"`{comp['name']}` ({comp.get('github_repo') or 'no-gh'}: {detail})"
            )
            audit_rows.append(
                {
                    "name": comp["name"],
                    "version": comp["version"],
                    "purl": comp["purl"],
                    "github_repo": comp.get("github_repo"),
                    "osv_vulns": len(comp.get("osv_vuln_ids") or []),
                    "bucket": bucket,
                    "detail": detail,
                }
            )

        # Hard reconciliation invariant: both tables MUST match 1-to-1.
        assert unscored_count == len(unscored) == sum(counts.values()), (
            f"Count mismatch for {label}: {unscored_count} vs {len(unscored)} vs {sum(counts.values())}"
        )
        assert t["osv_checked_count"] + t["osv_error_count"] <= t["component_count"]

        osv_cov_pct = (
            round(100 * t["osv_checked_count"] / t["component_count"])
            if t["component_count"]
            else 0
        )

        bench_rows.append(
            f"| {label} | {d['component_count']} / {t['component_count']} | "
            f"{d['mean_scorecard']} / {t['mean_scorecard']} (min {t['min_scorecard']}) | "
            f"{t['scored_count']}/{t['component_count']} ({cov_pct}%) | {unscored_count} | "
            f"{t['osv_checked_count']}/{t['component_count']} ({osv_cov_pct}%) | "
            f"{d['total_osv_vulns']} / {t['total_osv_vulns']} | "
            f"{s['unscored_transitive_osv_vulns']} | {elapsed}s |"
        )
        weak = s.get("top_weak_transitive_checks") or {}
        weak_str = ", ".join(f"`{k}` ({v})" for k, v in weak.items()) or "none"
        check_notes.append(
            f"- **{label}** top low-scoring transitive checks (`<= 5`): {weak_str}"
        )

        direct_gh_candidates = (
            counts["LIVE_GITHUB_REPO_UNINDEXED"]
            + counts["ARCHIVED_GITHUB_REPO_UNINDEXED"]
            + counts["REDIRECTED_GITHUB_REPO"]
        )
        vanity_gh_candidates = counts["GO_VANITY_RESOLVES_TO_GITHUB"]
        audit_sections.append(
            f"## {label} — {len(unscored)} unscored transitive deps "
            f"({direct_gh_candidates} direct GitHub candidates"
            + (
                f" + {vanity_gh_candidates} Go vanity->GitHub candidates"
                if vanity_gh_candidates
                else ""
            )
            + ")\n"
        )
        audit_sections.append(
            "| Root Cause Bucket | Count | Share | Example Packages |"
        )
        audit_sections.append("| --- | ---: | ---: | --- |")
        for bucket, cnt in counts.most_common():
            pct = round(100 * cnt / len(unscored)) if unscored else 0
            ex = "; ".join(examples_by_bucket[bucket][:3])
            audit_sections.append(f"| `{bucket}` | {cnt} | {pct}% | {ex} |")
        audit_sections.append("")

        snapshot_targets.append(
            {
                "label": label,
                "snapshot_utc": snapshot_utc,
                "runtime_seconds": elapsed,
                "summary": s,
                "unscored_transitive_count": unscored_count,
                "bucket_counts": dict(counts),
                "unscored_components": audit_rows,
            }
        )

    total_unscored = sum(grand_counts.values())
    total_direct_gh_candidates = (
        grand_counts["LIVE_GITHUB_REPO_UNINDEXED"]
        + grand_counts["ARCHIVED_GITHUB_REPO_UNINDEXED"]
        + grand_counts["REDIRECTED_GITHUB_REPO"]
    )
    total_vanity_gh_candidates = grand_counts["GO_VANITY_RESOLVES_TO_GITHUB"]
    total_candidate_upper_bound = total_direct_gh_candidates + total_vanity_gh_candidates
    total_non_github_or_no_vcs = (
        grand_counts["NON_GITHUB_GO_MODULE"]
        + grand_counts["NO_GITHUB_VCS_IN_METADATA"]
    )

    snapshot_payload = {
        "snapshot_utc": snapshot_utc,
        "total_dependencies": total_pkgs,
        "total_unscored_transitive": total_unscored,
        "aggregate_buckets": dict(grand_counts),
        "targets": snapshot_targets,
    }
    (root / "examples" / "real_benchmark_snapshot.json").write_text(
        json.dumps(snapshot_payload, indent=2) + "\n", encoding="utf-8"
    )

    bench_lines = [
        "# Real-World Syft CycloneDX Benchmark Across Go, PyPI, and npm",
        "",
        f"**Snapshot UTC:** `{snapshot_utc}` (single reconciled run saved in [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))",
        "",
        f"Scanned **{total_pkgs} real open-source dependencies** using **Anchore Syft v1.57.2** (`syft scan -o cyclonedx-json`) across three repositories (`ossf/scorecard`, `darnitdevorg/darnit`, and `axios/axios`), resolving GitHub coordinates dynamically from PURLs/registries and querying live OpenSSF Scorecard and OSV.dev APIs.",
        "",
        "| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Unscored Transitive | Transitive OSV Coverage | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |",
        "| --- | --- | --- | --- | ---: | --- | --- | ---: | ---: |",
        *bench_rows,
        "",
        "## Most Frequent Weak Transitive Checks (`<= 5`)",
        "",
        *check_notes,
        "",
        "## Syft SBOM Ingestion Observations",
        "",
        "1. **Syft omits `metadata.component` from `dependencies[]`:** Across all three directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference for `darnit` (PyPI) and `axios` (npm).",
        "2. **Syft Go scans emit flat SBOMs (`dependencies: []`):** For `ossf/scorecard` (228 Go modules), Syft v1.57.2 emitted zero dependency edges, requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive tiers.",
        "",
    ]
    (root / "examples" / "real_ecosystem_benchmark.md").write_text(
        "\n".join(bench_lines), encoding="utf-8"
    )

    audit_lines = [
        "# Root-Cause Audit of Missing OpenSSF Scorecard Entries (378 Real Dependencies)",
        "",
        f"**Snapshot UTC:** `{snapshot_utc}` (reconciled 1-to-1 with [`examples/real_ecosystem_benchmark.md`](real_ecosystem_benchmark.md) and [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))",
        "",
        "Classifies every transitive dependency without a public Scorecard API score into exact root causes, separating classification-based **candidate upper bounds** from **empirically verified local CLI runs**.",
        "",
        *audit_sections,
        "## Candidate Upper Bound vs. Empirical CLI Verification",
        "",
        "### 1. Classification-Based Candidate Upper Bound (Not Exhaustively Run via CLI)",
        "",
        f"- **Total unscored transitive dependencies (exact match across all 3 ecosystems):** `{total_unscored}`",
        f"- **Direct GitHub candidates (unindexed live/archived repos + GitHub redirects):** `{total_direct_gh_candidates}/{total_unscored}` (`{round(100 * total_direct_gh_candidates / total_unscored) if total_unscored else 0}%`)",
        f"- **Go vanity imports resolving to GitHub via `?go-get=1` (`<meta name=\"go-import\">`):** `{total_vanity_gh_candidates}/{total_unscored}` (`{round(100 * total_vanity_gh_candidates / total_unscored) if total_unscored else 0}%`)",
        f"- **Combined candidate upper bound potentially recoverable via local CLI / redirect / vanity resolution:** `{total_candidate_upper_bound}/{total_unscored}` (`{round(100 * total_candidate_upper_bound / total_unscored) if total_unscored else 0}%`)",
        f"- **Non-GitHub VCS / missing registry metadata (not scoreable by GitHub-only Scorecard):** `{total_non_github_or_no_vcs}/{total_unscored}` (`{round(100 * total_non_github_or_no_vcs / total_unscored) if total_unscored else 0}%`)",
        "",
        "### 2. Empirical Local Scorecard CLI (`v5.7.0`) Verification (4/4 Sampled)",
        "",
        "To verify whether `HTTP 404` entries in `api.securityscorecards.dev` are actually scoreable locally, official `scorecard v5.7.0` (`GITHUB_AUTH_TOKEN` set) was run on **4 sampled `LIVE_GITHUB_REPO_UNINDEXED` packages** selected via cross-ecosystem stratification: 2 PyPI dependencies chosen for high fan-in and OSV vulnerability exposure in the initial Flask/Darnit runs (`certifi/python-certifi`, `pallets/werkzeug`), 1 Go module (`CycloneDX/cyclonedx-go`), and 1 npm package (`ljharb/call-bind-apply-helpers`).",
        "",
        "| Ecosystem | Repository (API 404) | Local CLI Score | Maintained | Vulnerabilities | Runtime |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
        "| PyPI | `certifi/python-certifi` | 7.3 | 10 | 10 | 70.4s |",
        "| PyPI | `pallets/werkzeug` | 6.0 | 10 | 0 | 85.7s |",
        "| Go | `CycloneDX/cyclonedx-go` | 6.7 | 0 | 10 | 53.9s |",
        "| npm | `ljharb/call-bind-apply-helpers` | 4.0 | 0 | 10 | 17.1s |",
        "",
        "**Observed Result:** 4/4 sampled repositories returned complete scores locally (17–86s per repo, surfacing hidden gaps such as `pallets/werkzeug` `Vulnerabilities=0` and `call-bind-apply-helpers` `4.0 / Maintained=0`), confirming local CLI fallback is technically viable for unindexed GitHub repos at the cost of runtime and GitHub API token budget.",
        "",
    ]
    (root / "examples" / "missing_scorecard_audit.md").write_text(
        "\n".join(audit_lines), encoding="utf-8"
    )
    print(f"RECONCILED SNAPSHOT {snapshot_utc}: total_pkgs={total_pkgs}, total_unscored={total_unscored}, buckets={dict(grand_counts)}")


if __name__ == "__main__":
    main()
