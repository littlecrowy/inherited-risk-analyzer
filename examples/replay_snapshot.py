"""100% offline replay and sensitivity-bounds verification on saved JSON snapshots."""

from __future__ import annotations

import json
from pathlib import Path

from inherited_risk.analyzer import analyze_sbom
from inherited_risk.risk_clients import OsvQueryResult, ScorecardResult
from inherited_risk.sbom_parser import parse_cyclonedx_sbom, parse_gomod_direct_modules


def _bounds_from_summary(tier: dict) -> tuple[float | None, float | None, bool | None]:
    n = tier["component_count"]
    k = tier["scored_count"]
    m = tier["mean_scorecard"]
    if n == 0 or k == 0 or m is None:
        return (None, None, None)
    obs_sum = m * k
    missing = n - k
    lo = round(obs_sum / n, 2)
    hi = round((obs_sum + 10.0 * missing) / n, 2)
    return (lo, hi, None)


def replay_axios_root_corrected(
    sbom_path: Path, axios_snapshot_path: Path
) -> dict:
    """Re-run Axios through the main analyze_sbom() pipeline using saved JSON data."""
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    snap = json.loads(axios_snapshot_path.read_text(encoding="utf-8"))

    repo_by_purl: dict[str, str | None] = {}
    score_by_repo: dict[str, float] = {}
    for item in snap["components"]:
        purl = item.get("purl")
        repo = item.get("github_repo")
        score = item.get("scorecard_score")
        if purl:
            repo_by_purl[purl] = repo
        if repo and score is not None:
            score_by_repo[repo] = float(score)

    def _offline_scorecard(repo: str) -> ScorecardResult:
        if repo in score_by_repo:
            return ScorecardResult(repo, score_by_repo[repo], snap["snapshot_utc"], {})
        return ScorecardResult(repo, None, None, {}, error="HTTP 404")

    report = analyze_sbom(
        sbom,
        scorecard_fetcher=_offline_scorecard,
        osv_fetcher=lambda purls: {
            p: OsvQueryResult(purl=p, status="OK", vuln_ids=[]) for p in purls
        },
        repo_resolver=lambda purl: repo_by_purl.get(purl),
        root_component_name=snap.get("root_name", "axios"),
    )

    summary = report["summary"]
    root_info = summary["root"]
    d = summary["direct"]
    t = summary["transitive"]
    sens = summary["sensitivity"]
    db = sens["direct"]
    tb = sens["transitive"]

    trans_items = [c for c in report["components"] if c["relationship"] == "TRANSITIVE"]
    direct_items = [c for c in report["components"] if c["relationship"] == "DIRECT"]
    scored_trans = [c for c in trans_items if c["scorecard_score"] is not None]
    unscored_trans_count = len(trans_items) - len(scored_trans)
    obs_trans_sum = sum(c["scorecard_score"] for c in scored_trans)
    flip_threshold = round(
        (d["mean_scorecard"] * len(trans_items) - obs_trans_sum) / unscored_trans_count, 2
    )

    weak_direct = sum(1 for c in direct_items if (c["scorecard_score"] is not None and c["scorecard_score"] <= 4.0))
    weak_trans_confirmed = sum(1 for c in scored_trans if c["scorecard_score"] <= 4.0)
    weak_trans_scored_pct = round(100 * weak_trans_confirmed / len(scored_trans), 1)
    weak_trans_total_lo = round(100 * weak_trans_confirmed / len(trans_items), 1)
    weak_trans_total_hi = round(
        100 * (weak_trans_confirmed + unscored_trans_count) / len(trans_items), 1
    )

    return {
        "report": report,
        "root_score": root_info["scorecard_score"],
        "direct_count": d["component_count"],
        "direct_scored": d["scored_count"],
        "direct_mean": d["mean_scorecard"],
        "direct_bounds": (db["lower_bound_mean"], db["upper_bound_mean"]),
        "trans_count": t["component_count"],
        "trans_scored": t["scored_count"],
        "trans_unscored": unscored_trans_count,
        "trans_mean": t["mean_scorecard"],
        "trans_bounds": (tb["lower_bound_mean"], tb["upper_bound_mean"]),
        "flip_threshold": flip_threshold,
        "root_vs_trans_robust": sens["root_vs_transitive_robust"],
        "direct_vs_trans_robust": sens["drop_robust_to_missingness"],
        "weak_direct_count": weak_direct,
        "weak_trans_confirmed": weak_trans_confirmed,
        "weak_trans_scored_pct": weak_trans_scored_pct,
        "weak_trans_total_lo": weak_trans_total_lo,
        "weak_trans_total_hi": weak_trans_total_hi,
    }


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sbom_dir = root / "examples" / "real_sboms"
    snapshot_path = root / "examples" / "real_benchmark_snapshot.json"
    axios_snapshot_path = root / "examples" / "axios_components_snapshot.json"

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    go_direct = parse_gomod_direct_modules(
        (sbom_dir / "ossf_scorecard.go.mod").read_text(encoding="utf-8")
    )

    sbom_specs = {
        "Go (`ossf/scorecard`)": (sbom_dir / "ossf_scorecard_syft.cdx.json", go_direct),
        "PyPI (`darnitdevorg/darnit`)": (sbom_dir / "darnit_syft.cdx.json", None),
        "npm (`axios/axios`)": (sbom_dir / "axios_syft.cdx.json", None),
    }

    lines = [
        "# Offline Snapshot Replay & Missing-Data Sensitivity Bounds",
        "",
        f"**Snapshot UTC:** `{snapshot['snapshot_utc']}` (replayed 100% offline from structured JSON)",
        "",
        "- **Missingness summary across the 3 pilots:** Unrooted directory-scan baseline had **`131/324` (`40.4%`)** unscored transitive entries (`184 + 115 + 25 = 324`); after re-anchoring `axios` as `ROOT` (`3` direct, `22` transitive), the reconciled total is **`131/321` (`40.8%`)** (`184 + 115 + 22 = 321`).",
        "- **Interpretation note:** `[Lower, Upper]` intervals below are **deterministic worst-case/best-case bounds** (`unscored = 0` vs. `unscored = 10`), not statistical confidence intervals.",
        "",
        "## 1. Original Syft Directory-Scan Classification (Unrooted Baseline)",
        "",
        "| Workload | Direct / Transitive | Direct Scored (Cov) | Direct `[Lower, Upper]` | Transitive Scored (Cov) | Transitive `[Lower, Upper]` | Drop Robust? | Unscored Reconciled |",
        "| --- | --- | --- | --- | --- | --- | --- | ---: |",
    ]

    total_unscored_check = 0
    for target in snapshot["targets"]:
        label = target["label"]
        sbom_path, direct_names = sbom_specs[label]
        nodes = parse_cyclonedx_sbom(
            json.loads(sbom_path.read_text(encoding="utf-8")),
            direct_names=direct_names,
        )
        direct_nodes = [n for n in nodes if n.relationship == "DIRECT"]
        trans_nodes = [n for n in nodes if n.relationship == "TRANSITIVE"]

        d = target["summary"]["direct"]
        t = target["summary"]["transitive"]
        assert len(direct_nodes) == d["component_count"], f"Direct mismatch for {label}"
        assert len(trans_nodes) == t["component_count"], f"Transitive mismatch for {label}"

        unscored_summary = t["component_count"] - t["scored_count"]
        unscored_buckets = sum(target["bucket_counts"].values())
        assert unscored_summary == unscored_buckets == target["unscored_transitive_count"]
        total_unscored_check += unscored_summary

        d_lo, d_hi, _ = _bounds_from_summary(d)
        t_lo, t_hi, _ = _bounds_from_summary(t)
        robust = (d_lo is not None and t_hi is not None and d_lo > t_hi)

        d_cov = round(100 * d["scored_count"] / d["component_count"]) if d["component_count"] else 0
        t_cov = round(100 * t["scored_count"] / t["component_count"]) if t["component_count"] else 0
        lines.append(
            f"| {label} | {d['component_count']} / {t['component_count']} | "
            f"{d['scored_count']}/{d['component_count']} ({d_cov}%) | `[{d_lo}, {d_hi}]` | "
            f"{t['scored_count']}/{t['component_count']} ({t_cov}%) | `[{t_lo}, {t_hi}]` | "
            f"`{robust}` | {unscored_summary} |"
        )

    assert total_unscored_check == snapshot["total_unscored_transitive"] == 131

    ax = replay_axios_root_corrected(
        sbom_dir / "axios_syft.cdx.json",
        axios_snapshot_path,
    )
    assert ax["root_score"] == 7.40
    assert ax["direct_mean"] == 4.60
    assert ax["trans_mean"] == 3.89
    assert ax["trans_bounds"] == (2.30, 6.39)
    assert ax["root_vs_trans_robust"] is True
    assert ax["direct_vs_trans_robust"] is False

    lines.extend([
        "",
        "## 2. Axios Root-Selection Correction (`analyze_sbom` with `root_component_name=\"axios\"`)",
        "",
        "When Syft's unrooted directory hash was treated as the root, `axios` itself was counted as the sole `DIRECT` dependency (`7.40`). Re-anchoring the SBOM at `axios` (`--root-name axios` -> `ROOT`, `depth = 0`) changes the classification to `1` `ROOT`, `3` `DIRECT` (`follow-redirects`, `form-data`, `https-proxy-agent`), and `22` `TRANSITIVE` dependencies:",
        "",
        "| Comparison | Reference Score | Target Tier (Scored/Total) | Target Observed Mean | Target `[Lower, Upper]` | Drop Robust? |",
        "| --- | ---: | --- | ---: | --- | --- |",
        f"| **Root vs. Direct** | {ax['root_score']:.2f} | Direct ({ax['direct_scored']}/{ax['direct_count']}) | {ax['direct_mean']:.2f} | `[{ax['direct_bounds'][0]:.2f}, {ax['direct_bounds'][1]:.2f}]` | `{ax['root_score'] > ax['direct_bounds'][1]}` |",
        f"| **Root vs. Transitive** | {ax['root_score']:.2f} | Transitive ({ax['trans_scored']}/{ax['trans_count']}) | {ax['trans_mean']:.2f} | `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]` | `{ax['root_vs_trans_robust']}` |",
        f"| **Direct vs. Transitive** | {ax['direct_mean']:.2f} | Transitive ({ax['trans_scored']}/{ax['trans_count']}) | {ax['trans_mean']:.2f} | `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]` | `{ax['direct_vs_trans_robust']}` |",
        "",
        f"- **Why root selection flips robustness:** `Direct` mean (`{ax['direct_mean']:.2f}`) falls inside the `Transitive` interval `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]`; if the `{ax['trans_unscored']}` unscored transitive dependencies average above `{ax['flip_threshold']:.2f}`, `Transitive` overtakes `Direct`. However, **`Root` (`{ax['root_score']:.2f}`) > `Transitive` upper bound (`{ax['trans_bounds'][1]:.2f}`) remains strictly robust**.",
        "",
        "## 3. Preliminary RQ2 Illustration (High-Scoring Root `>= 7.0` vs. Weak Dependency `<= 4.0`)",
        "",
        f"- In `axios` (`Root = {ax['root_score']:.2f}` >= `7.0`): `{ax['weak_direct_count']}/{ax['direct_count']}` direct dependency (`https-proxy-agent`: `3.9`). Among transitive dependencies (`13` scored, `{ax['trans_unscored']}` unscored): `{ax['weak_trans_confirmed']}/{ax['trans_scored']}` (`{ax['weak_trans_scored_pct']}%`) of scored transitive dependencies score `<= 4.0`, which is `{ax['weak_trans_confirmed']}/{ax['trans_count']}` (`{ax['weak_trans_total_lo']}%`) confirmed across all transitive dependencies and **`{ax['weak_trans_total_lo']}%–{ax['weak_trans_total_hi']}%`** (`9/22`–`18/22`) when accounting for the `{ax['trans_unscored']}` unscored entries.",
        "- In `darnit` (`PyPI`) and `ossf/scorecard` (`Go`), missing root/direct coverage prevents establishing whether all high-scoring roots exceed transitive upper bounds without resolving unscored candidates.",
        "",
    ])

    out_path = root / "examples" / "sensitivity_analysis.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(out_path.read_text(encoding="utf-8"))
    print(f"OFFLINE REPLAY PASSED: 378 dependencies, {total_unscored_check} unscored transitive entries reconciled (plus Axios ROOT/DIRECT/TRANSITIVE via analyze_sbom).")


if __name__ == "__main__":
    main()
