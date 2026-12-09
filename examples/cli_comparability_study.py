#!/usr/bin/env python3
"""Deterministic stratified Scorecard CLI recovery and API-vs-CLI comparability study."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_PATH = REPO_ROOT / "examples" / "real_benchmark_snapshot.json"
SCORECARD_BIN = REPO_ROOT / "tools" / "scorecard.exe"
OUT_JSON = REPO_ROOT / "examples" / "cli_recovery_and_comparability.json"
OUT_MD = REPO_ROOT / "examples" / "cli_recovery_and_comparability.md"

REPORT_SPECS = [
    ("Go (`ossf/scorecard`)", REPO_ROOT / "examples" / "real_scorecard_report.md"),
    ("PyPI (`darnitdevorg/darnit`)", REPO_ROOT / "examples" / "real_darnit_report.md"),
    ("npm (`axios/axios`)", REPO_ROOT / "examples" / "real_axios_report.md"),
]

TABLE_ROW_RE = re.compile(
    r"^\|\s*`[^`]+`\s*\|\s*`[^`]+`\s*\|\s*(DIRECT|TRANSITIVE)\s*\|\s*\d+\s*\|\s*`([^`]+)`\s*\|\s*([0-9]+(?:\.[0-9]+)?)\s*\|"
)


def select_unindexed_candidates(
    snapshot: dict[str, Any], per_ecosystem: int = 4
) -> list[dict[str, Any]]:
    """Deterministically select first N unique LIVE_GITHUB_REPO_UNINDEXED repos per target."""
    selected: list[dict[str, Any]] = []
    for target in snapshot["targets"]:
        label = target["label"]
        repo_counts: dict[str, int] = {}
        for item in target.get("unscored_components", []):
            if item.get("bucket") != "LIVE_GITHUB_REPO_UNINDEXED":
                continue
            repo = item.get("github_repo")
            if repo:
                repo_counts[repo] = repo_counts.get(repo, 0) + 1
        for repo in sorted(repo_counts, key=str.lower)[:per_ecosystem]:
            selected.append(
                {
                    "ecosystem": label,
                    "repo": repo,
                    "transitive_component_refs": repo_counts[repo],
                }
            )
    return selected


def select_scored_controls(per_ecosystem: int = 2) -> list[dict[str, Any]]:
    """Deterministically select first N unique API-scored transitive GitHub repos per report."""
    controls: list[dict[str, Any]] = []
    for label, report_path in REPORT_SPECS:
        repos: set[str] = set()
        for line in report_path.read_text(encoding="utf-8").splitlines():
            m = TABLE_ROW_RE.match(line)
            if not m:
                continue
            tier, repo, _score = m.groups()
            if tier == "TRANSITIVE" and "/" in repo and repo != "-":
                repos.add(repo)
        for repo in sorted(repos, key=str.lower)[:per_ecosystem]:
            controls.append({"ecosystem": label, "repo": repo})
    return controls


def fetch_scorecard_api(repo: str) -> dict[str, Any]:
    """Fetch public Scorecard REST API JSON for github.com/<repo>."""
    url = f"https://api.securityscorecards.dev/projects/github.com/{repo}"
    req = urllib.request.Request(url, headers={"User-Agent": "inherited-risk-analyzer/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        checks = {
            c["name"]: c["score"]
            for c in data.get("checks", [])
            if isinstance(c, dict) and "name" in c and "score" in c
        }
        sc = data.get("scorecard", {})
        return {
            "status": "OK",
            "date": data.get("date"),
            "version": sc.get("version"),
            "commit": sc.get("commit"),
            "score": data.get("score"),
            "checks": checks,
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"status": "ERROR", "error": str(exc)}


def run_scorecard_cli(repo: str, timeout_sec: int = 180) -> dict[str, Any]:
    """Run local scorecard CLI on github.com/<repo> and parse summary fields."""
    if not SCORECARD_BIN.exists():
        return {"status": "ERROR", "error": "scorecard binary missing"}

    start = time.monotonic()
    try:
        proc = subprocess.run(
            [str(SCORECARD_BIN), f"--repo=github.com/{repo}", "--format=json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "elapsed_seconds": round(time.monotonic() - start, 2),
            "error": f"timed out after {timeout_sec}s",
        }

    elapsed = round(time.monotonic() - start, 2)
    if proc.returncode != 0:
        err_line = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["unknown CLI error"]
        return {
            "status": "ERROR",
            "elapsed_seconds": elapsed,
            "error": err_line[0][:240],
        }

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "status": "ERROR",
            "elapsed_seconds": elapsed,
            "error": f"invalid JSON: {exc}",
        }

    checks = {
        c["name"]: c["score"]
        for c in data.get("checks", [])
        if isinstance(c, dict) and "name" in c and "score" in c
    }
    sc = data.get("scorecard", {})
    return {
        "status": "OK",
        "elapsed_seconds": elapsed,
        "date": data.get("date"),
        "version": sc.get("version"),
        "commit": sc.get("commit"),
        "score": data.get("score"),
        "checks": checks,
    }


def render_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown report for the recovery and comparability study."""
    lines: list[str] = [
        "# Stratified Scorecard CLI Recovery & API-vs-CLI Comparability Study",
        "",
        f"- **Snapshot UTC:** `{payload['generated_utc']}`",
        f"- **Local Scorecard CLI:** `{payload['cli_version_note']}`",
        "- **Selection rule (exploratory convenience sample, non-random):** First `4` unique `LIVE_GITHUB_REPO_UNINDEXED` repos (case-insensitive alphabetical) per ecosystem (`12` total, without inferring a population-wide recovery rate) + first `2` unique already-API-scored transitive repos per ecosystem (`6` controls).",
        "",
        "## 1. Stratified CLI Recovery (12 Unindexed API-404 GitHub Repos)",
        "",
        (
            f"- **Overall recovery:** `{payload['recovery_summary']['recovered_repos']}/"
            f"{payload['recovery_summary']['attempted_repos']}` unique repos "
            f"(`{payload['recovery_summary']['covered_component_refs']}` transitive component records)."
        ),
        "",
        "| Ecosystem | GitHub Repo | Refs in Pilot | Status | CLI Score | Runtime (s) | Lowest CLI Checks (`<= 5`) |",
        "| --- | --- | ---: | --- | ---: | ---: | --- |",
    ]

    for row in payload["recovery_results"]:
        cli = row["cli"]
        if cli["status"] == "OK":
            low = [f"{k}={v}" for k, v in sorted(cli["checks"].items()) if 0 <= v <= 5][:4]
            low_str = ", ".join(low) if low else "None"
            lines.append(
                f"| {row['ecosystem']} | `{row['repo']}` | {row['transitive_component_refs']} | "
                f"`OK` | **{cli['score']}** | {cli['elapsed_seconds']} | `{low_str}` |"
            )
        else:
            lines.append(
                f"| {row['ecosystem']} | `{row['repo']}` | {row['transitive_component_refs']} | "
                f"`{cli['status']}` | - | {cli.get('elapsed_seconds', '-')} | `{cli.get('error', '')[:80]}` |"
            )

    lines.extend(
        [
            "",
            "### Observed Transitive Mean Impact (If Merged Without Separating Collection Modes)",
            "",
            "| Pilot Workload | API-Only Scored | API-Only Transitive Mean | + Sampled CLI Recovered | Combined Transitive Mean | Shift |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in payload["workload_shift"]:
        lines.append(
            f"| {row['ecosystem']} | {row['api_scored']}/{row['total_transitive']} | "
            f"{row['api_mean']:.2f} | +{row['cli_recovered_components']} refs | "
            f"**{row['combined_mean']:.2f}** | {row['delta']:+.2f} |"
        )

    lines.extend(
        [
            "",
            "## 2. Consistent API–CLI Score Differences in Six Matched Repositories",
            "",
            "| Ecosystem | GitHub Repo | API Score (`ver` / `date`) | CLI Score (`ver` / `date`) | Delta (`CLI - API`) | Commit Match | Notable Check Deltas |",
            "| --- | --- | --- | --- | ---: | --- | --- |",
        ]
    )
    for row in payload["comparability_results"]:
        api = row["api"]
        cli = row["cli"]
        if api["status"] == "OK" and cli["status"] == "OK":
            delta = round(cli["score"] - api["score"], 2)
            same_commit = (
                "Same"
                if api.get("commit") and api.get("commit") == cli.get("commit")
                else f"`{str(api.get('commit') or '')[:7]}` vs `{str(cli.get('commit') or '')[:7]}`"
            )
            diffs = []
            for k in sorted(set(api["checks"]) | set(cli["checks"])):
                av = api["checks"].get(k)
                cv = cli["checks"].get(k)
                if av != cv:
                    diffs.append(f"{k}: {av}->{cv}")
            diff_str = "; ".join(diffs[:4]) if diffs else "None"
            lines.append(
                f"| {row['ecosystem']} | `{row['repo']}` | "
                f"{api['score']} (`{api.get('version')}` / `{str(api.get('date'))[:10]}`) | "
                f"{cli['score']} (`{cli.get('version')}` / `{str(cli.get('date'))[:10]}`) | "
                f"**{delta:+.1f}** | {same_commit} | {diff_str} |"
            )
        else:
            lines.append(
                f"| {row['ecosystem']} | `{row['repo']}` | `{api['status']}` | `{cli['status']}` | - | - | error |"
            )

    lines.extend(
        [
            "",
            "## Methodological Takeaway",
            "",
            "- API results and local CLI runs can differ in Scorecard engine version, scan timestamp, commit SHA, and token-dependent checks (such as `Vulnerabilities`).",
            "- Missing API scores should be reported alongside explicit coverage & provenance tags (`api` vs. `local_cli`) before combining across collection paths.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    if not os.environ.get("GITHUB_AUTH_TOKEN"):
        raise SystemExit("GITHUB_AUTH_TOKEN is required to run local scorecard CLI checks.")

    snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    candidates = select_unindexed_candidates(snapshot, per_ecosystem=4)
    controls = select_scored_controls(per_ecosystem=2)

    all_repos = sorted({item["repo"] for item in candidates + controls}, key=str.lower)
    cli_results: dict[str, dict[str, Any]] = {}
    api_results: dict[str, dict[str, Any]] = {}

    with ThreadPoolExecutor(max_workers=3) as pool:
        cli_futs = {pool.submit(run_scorecard_cli, r): r for r in all_repos}
        api_futs = {pool.submit(fetch_scorecard_api, c["repo"]): c["repo"] for c in controls}

        for fut in as_completed(cli_futs):
            repo = cli_futs[fut]
            cli_results[repo] = fut.result()
            print(f"[CLI] {repo}: {cli_results[repo]['status']} score={cli_results[repo].get('score')} ({cli_results[repo].get('elapsed_seconds')}s)")

        for fut in as_completed(api_futs):
            repo = api_futs[fut]
            api_results[repo] = fut.result()
            print(f"[API] {repo}: {api_results[repo]['status']} score={api_results[repo].get('score')}")

    recovery_rows = [
        {**c, "cli": cli_results[c["repo"]]}
        for c in candidates
    ]
    comparability_rows = [
        {**c, "api": api_results[c["repo"]], "cli": cli_results[c["repo"]]}
        for c in controls
    ]

    recovered_repos = sum(1 for r in recovery_rows if r["cli"]["status"] == "OK")
    covered_refs = sum(r["transitive_component_refs"] for r in recovery_rows if r["cli"]["status"] == "OK")

    workload_shift: list[dict[str, Any]] = []
    for target in snapshot["targets"]:
        label = target["label"]
        tsum = target["summary"]["transitive"]
        api_scored = int(tsum["scored_count"])
        total_trans = int(tsum["component_count"])
        api_mean = float(tsum["mean_scorecard"])
        api_sum = api_mean * api_scored

        add_sum = 0.0
        add_refs = 0
        for r in recovery_rows:
            if r["ecosystem"] == label and r["cli"]["status"] == "OK":
                add_sum += float(r["cli"]["score"]) * int(r["transitive_component_refs"])
                add_refs += int(r["transitive_component_refs"])

        new_mean = (api_sum + add_sum) / (api_scored + add_refs) if (api_scored + add_refs) else api_mean
        workload_shift.append(
            {
                "ecosystem": label,
                "api_scored": api_scored,
                "total_transitive": total_trans,
                "api_mean": round(api_mean, 2),
                "cli_recovered_components": add_refs,
                "combined_mean": round(new_mean, 2),
                "delta": round(new_mean - api_mean, 2),
            }
        )

    cli_versions = {
        r["version"] for r in cli_results.values() if r.get("status") == "OK" and r.get("version")
    }
    payload = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cli_version_note": ", ".join(sorted(cli_versions)) or "v5.7.0",
        "recovery_summary": {
            "attempted_repos": len(recovery_rows),
            "recovered_repos": recovered_repos,
            "covered_component_refs": covered_refs,
        },
        "recovery_results": recovery_rows,
        "workload_shift": workload_shift,
        "comparability_results": comparability_rows,
    }

    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    OUT_MD.write_text(render_markdown(payload), encoding="utf-8")
    print(f"Wrote {OUT_JSON.name} and {OUT_MD.name}")


if __name__ == "__main__":
    main()
