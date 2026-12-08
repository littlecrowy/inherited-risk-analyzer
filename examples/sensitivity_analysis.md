# Offline Snapshot Replay & Missing-Data Sensitivity Bounds

**Snapshot UTC:** `2026-12-08T15:21:18Z` (replayed 100% offline with zero network calls)

| Workload | Direct / Transitive | Direct Scored (Cov) | Direct `[Lower, Upper]` | Transitive Scored (Cov) | Transitive `[Lower, Upper]` | Drop Robust? | Unscored Reconciled |
| --- | --- | --- | --- | --- | --- | --- | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 25/44 (57%) | `[3.38, 7.7]` | 108/184 (59%) | `[2.9, 7.03]` | `False` | 76 |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 2/9 (22%) | `[1.57, 9.34]` | 69/115 (60%) | `[3.84, 7.84]` | `False` | 46 |
| npm (`axios/axios`) | 1 / 25 | 1/1 (100%) | `[7.4, 7.4]` | 16/25 (64%) | `[2.58, 6.18]` | `True` | 9 |

## Key Sensitivity Contrast

- **PyPI (`darnitdevorg/darnit`) is NOT robust to missing Scorecard scores:** Only `2/9` (22%) direct dependencies had API scores (observed mean `7.05`). Under worst-case/best-case bounds (`[1.57, 9.34]` vs. transitive `[3.84, 7.84]`), missing values easily invert the direct-vs-transitive ordering (e.g., if the 7 missing direct dependencies average `5.0`, the full direct mean becomes `5.46 < 6.40`).
- **npm (`axios/axios`) IS strictly robust to missing transitive scores:** Its sole direct dependency scored `7.40` (`[7.4, 7.4]`), while its 16 scored transitive dependencies averaged `4.03`. Even if all 9 unscored transitive dependencies received a perfect `10.0`, the full transitive upper bound is `6.18 < 7.40`.
