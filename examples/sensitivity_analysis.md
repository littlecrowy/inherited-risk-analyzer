# Offline Snapshot Replay & Missing-Data Sensitivity Bounds

**Snapshot UTC:** `2026-12-08T15:21:18Z` (replayed 100% offline from structured JSON)

- **Missingness summary across the 3 pilots:** Unrooted directory-scan baseline had **`131/324` (`40.4%`)** unscored transitive entries (`184 + 115 + 25 = 324`); after re-anchoring `axios` as `ROOT` (`3` direct, `22` transitive), the reconciled total is **`131/321` (`40.8%`)** (`184 + 115 + 22 = 321`).
- **Interpretation note:** `[Lower, Upper]` intervals below are **deterministic worst-case/best-case bounds** (`unscored = 0` vs. `unscored = 10`), not statistical confidence intervals.

## 1. Original Syft Directory-Scan Classification (Unrooted Baseline)

| Workload | Direct / Transitive | Direct Scored (Cov) | Direct `[Lower, Upper]` | Transitive Scored (Cov) | Transitive `[Lower, Upper]` | Drop Robust? | Unscored Reconciled |
| --- | --- | --- | --- | --- | --- | --- | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 25/44 (57%) | `[3.38, 7.7]` | 108/184 (59%) | `[2.9, 7.03]` | `False` | 76 |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 2/9 (22%) | `[1.57, 9.34]` | 69/115 (60%) | `[3.84, 7.84]` | `False` | 46 |
| npm (`axios/axios`) | 1 / 25 | 1/1 (100%) | `[7.4, 7.4]` | 16/25 (64%) | `[2.58, 6.18]` | `True` | 9 |

## 2. Axios Root-Selection Correction (`analyze_sbom` with `root_component_name="axios"`)

When Syft's unrooted directory hash was treated as the root, `axios` itself was counted as the sole `DIRECT` dependency (`7.40`). Re-anchoring the SBOM at `axios` (`--root-name axios` -> `ROOT`, `depth = 0`) changes the classification to `1` `ROOT`, `3` `DIRECT` (`follow-redirects`, `form-data`, `https-proxy-agent`), and `22` `TRANSITIVE` dependencies:

| Comparison | Reference Score | Target Tier (Scored/Total) | Target Observed Mean | Target `[Lower, Upper]` | Drop Robust? |
| --- | ---: | --- | ---: | --- | --- |
| **Root vs. Direct** | 7.40 | Direct (3/3) | 4.60 | `[4.60, 4.60]` | `True` |
| **Root vs. Transitive** | 7.40 | Transitive (13/22) | 3.89 | `[2.30, 6.39]` | `True` |
| **Direct vs. Transitive** | 4.60 | Transitive (13/22) | 3.89 | `[2.30, 6.39]` | `False` |

- **Why root selection flips robustness:** `Direct` mean (`4.60`) falls inside the `Transitive` interval `[2.30, 6.39]`; if the `9` unscored transitive dependencies average above `5.62`, `Transitive` overtakes `Direct`. However, **`Root` (`7.40`) > `Transitive` upper bound (`6.39`) remains strictly robust**.

## 3. Preliminary RQ2 Illustration (High-Scoring Root `>= 7.0` vs. Weak Dependency `<= 4.0`)

- In `axios` (`Root = 7.40` >= `7.0`): `1/3` direct dependency (`https-proxy-agent`: `3.9`). Among transitive dependencies (`13` scored, `9` unscored): `9/13` (`69.2%`) of scored transitive dependencies score `<= 4.0`, which is `9/22` (`40.9%`) confirmed across all transitive dependencies and **`40.9%–81.8%`** (`9/22`–`18/22`) when accounting for the `9` unscored entries.
- In `darnit` (`PyPI`) and `ossf/scorecard` (`Go`), missing root/direct coverage prevents establishing whether all high-scoring roots exceed transitive upper bounds without resolving unscored candidates.
