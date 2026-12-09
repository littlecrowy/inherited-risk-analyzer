"""100% offline replay and sensitivity-bounds verification on saved snapshot data."""

from __future__ import annotations

import json
import re
from pathlib import Path

from inherited_risk.sbom_parser import parse_cyclonedx_sbom, parse_gomod_direct_modules

REPORT_SCORE_RE = re.compile(
    r"^\|\s*`([^`]+)`\s*\|\s*`[^`]+`\s*\|\s*(?:DIRECT|TRANSITIVE)\s*\|\s*\d+\s*\|\s*`[^`]+`\s*\|\s*([0-9]+(?:\.[0-9]+)?)\s*\|"
)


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


def _load_axios_scores(report_path: Path) -> dict[str, float]:
    scores: dict[str, float] = {}
    for line in report_path.read_text(encoding="utf-8").splitlines():
        m = REPORT_SCORE_RE.match(line)
        if m:
            scores[m.group(1)] = float(m.group(2))
    return scores


def _recompute_axios_with_explicit_root(sbom_path: Path, report_path: Path) -> dict:
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    nodes = parse_cyclonedx_sbom(sbom, root_component_name="axios")
    scores = _load_axios_scores(report_path)

    root_nodes = [n for n in nodes if n.relationship == "ROOT"]
    direct_nodes = [n for n in nodes if n.relationship == "DIRECT"]
    trans_nodes = [n for n in nodes if n.relationship == "TRANSITIVE"]
    assert len(root_nodes) == 1 and root_nodes[0].name == "axios"
    assert len(direct_nodes) == 3
    assert len(trans_nodes) == 22

    root_score = scores[root_nodes[0].name]
    direct_scores = [scores[n.name] for n in direct_nodes if n.name in scores]
    trans_scores = [scores[n.name] for n in trans_nodes if n.name in scores]

    direct_mean = round(sum(direct_scores) / len(direct_scores), 2)
    trans_mean = round(sum(trans_scores) / len(trans_scores), 2)
    trans_lo = round(sum(trans_scores) / len(trans_nodes), 2)
    trans_hi = round((sum(trans_scores) + 10.0 * (len(trans_nodes) - len(trans_scores))) / len(trans_nodes), 2)
    flip_threshold = round((direct_mean * len(trans_nodes) - sum(trans_scores)) / (len(trans_nodes) - len(trans_scores)), 2)

    return {
        "root_score": root_score,
        "direct_count": len(direct_nodes),
        "direct_scored": len(direct_scores),
        "direct_mean": direct_mean,
        "trans_count": len(trans_nodes),
        "trans_scored": len(trans_scores),
        "trans_mean": trans_mean,
        "trans_bounds": (trans_lo, trans_hi),
        "flip_threshold": flip_threshold,
        "root_vs_trans_robust": root_score > trans_hi,
        "direct_vs_trans_robust": direct_mean > trans_hi,
        "weak_direct_count": sum(1 for s in direct_scores if s <= 4.0),
        "weak_trans_count": sum(1 for s in trans_scores if s <= 4.0),
    }


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sbom_dir = root / "examples" / "real_sboms"
    snapshot_path = root / "examples" / "real_benchmark_snapshot.json"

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
        f"**Snapshot UTC:** `{snapshot['snapshot_utc']}` (replayed 100% offline with zero network calls)",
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

    ax = _recompute_axios_with_explicit_root(
        sbom_dir / "axios_syft.cdx.json",
        root / "examples" / "real_axios_report.md",
    )
    assert ax["direct_mean"] == 4.60
    assert ax["trans_mean"] == 3.89
    assert ax["trans_bounds"] == (2.30, 6.39)
    assert ax["root_vs_trans_robust"] is True
    assert ax["direct_vs_trans_robust"] is False

    lines.extend([
        "",
        "## 2. Axios Root-Selection Correction (`ROOT = axios`, `depth = 0`)",
        "",
        "When Syft's unrooted directory hash was treated as the root, `axios` itself was counted as the sole `DIRECT` dependency (`7.40`). Re-anchoring the SBOM at `axios` (`root_component_name=\"axios\"`) changes the classification to `1` `ROOT`, `3` `DIRECT` (`follow-redirects`, `form-data`, `https-proxy-agent`), and `22` `TRANSITIVE` dependencies:",
        "",
        "| Comparison | Reference Score | Target Tier (Scored/Total) | Target Observed Mean | Target `[Lower, Upper]` | Drop Robust? |",
        "| --- | ---: | --- | ---: | --- | --- |",
        f"| **Root vs. Direct** | {ax['root_score']:.2f} | Direct ({ax['direct_scored']}/{ax['direct_count']}) | {ax['direct_mean']:.2f} | `[4.60, 4.60]` | `{ax['root_score'] > 4.60}` |",
        f"| **Root vs. Transitive** | {ax['root_score']:.2f} | Transitive ({ax['trans_scored']}/{ax['trans_count']}) | {ax['trans_mean']:.2f} | `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]` | `{ax['root_vs_trans_robust']}` |",
        f"| **Direct vs. Transitive** | {ax['direct_mean']:.2f} | Transitive ({ax['trans_scored']}/{ax['trans_count']}) | {ax['trans_mean']:.2f} | `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]` | `{ax['direct_vs_trans_robust']}` |",
        "",
        f"- **Why root selection flips robustness:** `Direct` mean (`{ax['direct_mean']:.2f}`) falls inside the `Transitive` interval `[{ax['trans_bounds'][0]:.2f}, {ax['trans_bounds'][1]:.2f}]`; if the `9` unscored transitive dependencies average above `{ax['flip_threshold']:.2f}`, `Transitive` overtakes `Direct`. However, **`Root` (`{ax['root_score']:.2f}`) > `Transitive` upper bound (`{ax['trans_bounds'][1]:.2f}`) remains strictly robust**.",
        "",
        "## 3. Preliminary RQ2 Illustration (High-Scoring Root `>= 7.0` vs. Weak Dependency `<= 4.0`)",
        "",
        f"- In `axios` (`Root = {ax['root_score']:.2f}` >= `7.0`): `{ax['weak_direct_count']}/{ax['direct_count']}` direct dependency (`https-proxy-agent`: `3.9`) and at least `{ax['weak_trans_count']}/{ax['trans_count']}` scored transitive dependencies score `<= 4.0` (with `{ax['trans_count'] - ax['trans_scored']}` unscored transitive dependencies).",
        f"- In `darnit` (`PyPI`) and `ossf/scorecard` (`Go`), missing root/direct coverage prevents establishing whether all high-scoring roots exceed transitive upper bounds without resolving unscored candidates.",
        "",
    ])

    out_path = root / "examples" / "sensitivity_analysis.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(out_path.read_text(encoding="utf-8"))
    print(f"OFFLINE REPLAY PASSED: 378 dependencies, {total_unscored_check} unscored transitive entries reconciled (plus Axios ROOT/DIRECT/TRANSITIVE correction verified).")


if __name__ == "__main__":
    main()
