# GUAC v1.1.0 Ingestion & Dependency Graph Reconciliation

- **Snapshot UTC:** `2026-12-09T03:15:56Z`
- **GUAC Version / Backend:** `v1.1.0` (`keyvalue/memmap`)

| Case | Spec | HasSBOM | GUAC Edges | DIRECT / INDIRECT / UNKNOWN | Parser Direct / Transitive | Overlap | Parser-Only / GUAC-Only |
| --- | --- | ---: | ---: | --- | --- | ---: | --- |
| `axios_syft_raw_1_7` | `1.7` | 0 | 0 | `0 / 0 / 0` | `1 / 25` | 0 | `26 / 0` |
| `axios_syft_1_6` | `1.6` | 1 | 65 | `38 / 0 / 27` | `1 / 25` | 26 | `0 / 1` |
| `axios_syft_1_6_reversed` | `1.6` | 1 | 65 | `38 / 0 / 27` | `1 / 25` | 26 | `0 / 1` |
| `axios_rooted_first` | `1.6` | 1 | 66 | `38 / 9 / 19` | `3 / 22` | 25 | `0 / 0` |
| `axios_rooted_last` | `1.6` | 1 | 62 | `38 / 0 / 24` | `3 / 22` | 25 | `0 / 0` |
| `darnit_syft_1_6` | `1.6` | 1 | 360 | `235 / 0 / 125` | `9 / 115` | 124 | `0 / 1` |
| `scorecard_syft_1_6` | `1.6` | 1 | 229 | `0 / 0 / 229` | `44 / 184` | 228 | `0 / 1` |
| `issue_56_minimal_first` | `1.6` | 1 | 5 | `3 / 2 / 0` | `1 / 2` | 3 | `0 / 0` |
| `issue_56_minimal_last` | `1.6` | 1 | 6 | `3 / 0 / 3` | `1 / 2` | 3 | `0 / 0` |

## Key Observations

1. **Syft `v1.57.2` CycloneDX `1.7` compatibility gap:** Unmodified Syft `1.7` SBOMs failed ingestion in GUAC `v1.1.0` (`no document processor registered`, 0 `HasSBOM` / 0 `IsDependency`) while `guacone` still exited with status `0`.
2. **Synthetic directory `metadata.component` -> `UNKNOWN` edges:** Normalized `1.6` Syft scans linked every package (`27` in `axios`, `125` in `darnit`, `229` in `ossf/scorecard`) to the synthetic `guac:cdx/...` root with `UNKNOWN` and `0` `INDIRECT` edges.
3. **Flat Go SBOMs (`ossf/scorecard`) & extra file artifact nodes:** GUAC emitted `229` `UNKNOWN` edges for `ossf/scorecard` (`0` `DIRECT`), and included 1 extra synthetic/file coordinate in `guac_only_coords` per Syft scan where `sbom_parser.py` intentionally filters `type: file` entries.
4. **Order sensitivity (`ossf/wg-bear#56`) confirmed on GUAC `v1.1.0`:** Both the 4-node reproducer (`INDIRECT: 2 -> 0`, `UNKNOWN: 0 -> 3`) and rooted `axios` (`INDIRECT: 9 -> 0`, `UNKNOWN: 19 -> 24`) dropped `INDIRECT` links to `0` when `dependencies[]` was reversed.
