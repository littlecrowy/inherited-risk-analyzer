"""Classify root causes of missing OpenSSF Scorecard API entries across real SBOMs."""

from __future__ import annotations

import json
import os
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from inherited_risk.analyzer import analyze_sbom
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
                return ("ARCHIVED_GITHUB_REPO_UNINDEXED", "public archived repo, HTTP 404 in Scorecard API")
            return ("LIVE_GITHUB_REPO_UNINDEXED", f"public live repo (stars={data.get('stargazers_count')}), HTTP 404 in Scorecard API")
    except HTTPError as exc:
        if exc.code == 404:
            return ("GITHUB_REPO_NOT_FOUND", "GitHub 404 (stale/invalid metadata URL)")
        return ("GITHUB_API_ERROR", f"GitHub HTTP {exc.code}")
    except (URLError, TimeoutError) as exc:
        return ("GITHUB_API_ERROR", str(exc))


def classify_unscored_component(comp: dict[str, Any], token: str | None) -> tuple[str, str]:
    purl = comp.get("purl") or ""
    repo = comp.get("github_repo")
    err = comp.get("scorecard_error") or ""

    if not repo:
        if purl.startswith("pkg:golang/") and "github.com/" not in purl.lower():
            return ("NON_GITHUB_GO_MODULE", f"non-GitHub Go vanity/host path ({comp['name']})")
        return ("NO_GITHUB_VCS_IN_METADATA", "no GitHub URL in registry metadata / SBOM")

    if "404" in err:
        return check_github_repo_status(repo, token)

    return ("SCORECARD_API_OTHER_ERROR", err or "unknown error")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sbom_dir = root / "examples" / "real_sboms"
    gomod_path = root / "scan_targets" / "scorecard" / "go.mod"
    go_direct = parse_gomod_direct_modules(gomod_path.read_text(encoding="utf-8"))
    token = _get_gh_token()

    targets = [
        ("Go (`ossf/scorecard`)", sbom_dir / "ossf_scorecard_syft.cdx.json", go_direct),
        ("PyPI (`darnitdevorg/darnit`)", sbom_dir / "darnit_syft.cdx.json", None),
        ("npm (`axios/axios`)", sbom_dir / "axios_syft.cdx.json", None),
    ]

    lines = [
        "# Root-Cause Audit of Missing OpenSSF Scorecard Entries (378 Real Dependencies)",
        "",
        "Classifies every transitive dependency without a public Scorecard API score into exact root causes to determine what proportion is recoverable via local Scorecard CLI execution vs. non-GitHub VCS / metadata gaps.",
        "",
    ]

    grand_counts: Counter[str] = Counter()
    recoverable_samples: list[str] = []

    for label, sbom_path, direct_names in targets:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        report = analyze_sbom(sbom, max_workers=16, direct_names=direct_names)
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
        for comp, (bucket, detail) in zip(unscored, classified):
            counts[bucket] += 1
            grand_counts[bucket] += 1
            examples_by_bucket.setdefault(bucket, []).append(
                f"`{comp['name']}` ({comp.get('github_repo') or 'no-gh'}: {detail})"
            )
            if bucket in {"LIVE_GITHUB_REPO_UNINDEXED", "ARCHIVED_GITHUB_REPO_UNINDEXED"} and comp.get("github_repo"):
                if comp["github_repo"] not in recoverable_samples:
                    recoverable_samples.append(comp["github_repo"])

        recoverable = (
            counts["LIVE_GITHUB_REPO_UNINDEXED"]
            + counts["ARCHIVED_GITHUB_REPO_UNINDEXED"]
            + counts["REDIRECTED_GITHUB_REPO"]
        )
        lines.append(f"## {label} — {len(unscored)} unscored transitive deps ({recoverable} recoverable via local CLI/redirect)")
        lines.append("")
        lines.append("| Root Cause Bucket | Count | Share | Example Packages |")
        lines.append("| --- | ---: | ---: | --- |")
        for bucket, cnt in counts.most_common():
            pct = round(100 * cnt / len(unscored)) if unscored else 0
            ex = "; ".join(examples_by_bucket[bucket][:3])
            lines.append(f"| `{bucket}` | {cnt} | {pct}% | {ex} |")
        lines.append("")

    total_unscored = sum(grand_counts.values())
    total_recoverable = (
        grand_counts["LIVE_GITHUB_REPO_UNINDEXED"]
        + grand_counts["ARCHIVED_GITHUB_REPO_UNINDEXED"]
        + grand_counts["REDIRECTED_GITHUB_REPO"]
    )
    lines.append("## Aggregate Root-Cause Breakdown Across All 3 Ecosystems")
    lines.append("")
    lines.append(
        f"- **Total unscored transitive dependencies:** `{total_unscored}`"
    )
    lines.append(
        f"- **Recoverable via local Scorecard CLI or GitHub redirect resolution:** `{total_recoverable}/{total_unscored}` (`{round(100 * total_recoverable / total_unscored) if total_unscored else 0}%`)"
    )
    lines.append(
        f"- **Non-GitHub VCS / missing metadata (cannot be scored by GitHub-only Scorecard):** `{grand_counts['NON_GITHUB_GO_MODULE'] + grand_counts['NO_GITHUB_VCS_IN_METADATA']}/{total_unscored}`"
    )
    lines.append("")

    out = root / "examples" / "missing_scorecard_audit.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(out.read_text(encoding="utf-8"))
    print("SAMPLE_RECOVERABLE_REPOS:", ",".join(recoverable_samples[:5]))


if __name__ == "__main__":
    main()
