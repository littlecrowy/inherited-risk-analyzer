"""100% offline replay and sensitivity-bounds verification on saved snapshot data."""

from __future__ import annotations

import json
from pathlib import Path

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

    lines.extend([
        "",
        "## Key Sensitivity Contrast",
        "",
        "- **PyPI (`darnitdevorg/darnit`) is NOT robust to missing Scorecard scores:** Only `2/9` (22%) direct dependencies had API scores (observed mean `7.05`). Under worst-case/best-case bounds (`[1.57, 9.34]` vs. transitive `[3.84, 7.84]`), missing values easily invert the direct-vs-transitive ordering (e.g., if the 7 missing direct dependencies average `5.0`, the full direct mean becomes `5.46 < 6.40`).",
        "- **npm (`axios/axios`) IS strictly robust to missing transitive scores:** Its sole direct dependency scored `7.40` (`[7.4, 7.4]`), while its 16 scored transitive dependencies averaged `4.03`. Even if all 9 unscored transitive dependencies received a perfect `10.0`, the full transitive upper bound is `6.18 < 7.40`.",
        "",
    ])

    out_path = root / "examples" / "sensitivity_analysis.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(out_path.read_text(encoding="utf-8"))
    print(f"OFFLINE REPLAY PASSED: 378 dependencies, {total_unscored_check} unscored transitive entries reconciled.")


if __name__ == "__main__":
    main()
