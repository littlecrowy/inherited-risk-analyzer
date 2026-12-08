# Real-World Syft CycloneDX Benchmark Across Go, PyPI, and npm

**Snapshot UTC:** `2026-12-08T14:51:39Z` (single reconciled run saved in [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))

Scanned **378 real open-source dependencies** using **Anchore Syft v1.57.2** (`syft scan -o cyclonedx-json`) across three repositories (`ossf/scorecard`, `darnitdevorg/darnit`, and `axios/axios`), resolving GitHub coordinates dynamically from PURLs/registries and querying live OpenSSF Scorecard and OSV.dev APIs.

| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Unscored Transitive | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |
| --- | --- | --- | --- | ---: | --- | ---: | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 5.95 / 4.94 (min 1.8) | 108/184 (59%) | 76 | 0 / 1 | 1 | 31.9s |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 7.05 / 6.34 (min 3.1) | 71/115 (62%) | 44 | 0 / 84 | 0 | 140.3s |
| npm (`axios/axios`) | 1 / 25 | 7.4 / 4.01 (min 2) | 17/25 (68%) | 8 | 0 / 0 | 0 | 16.5s |

## Most Frequent Weak Transitive Checks (`<= 5`)

- **Go (`ossf/scorecard`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (108), `SAST` (85), `Fuzzing` (80), `Security-Policy` (67), `Maintained` (66), `Code-Review` (60)
- **PyPI (`darnitdevorg/darnit`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (70), `SAST` (52), `Pinned-Dependencies` (44), `Code-Review` (38), `Token-Permissions` (34), `Fuzzing` (34)
- **npm (`axios/axios`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (17), `Fuzzing` (17), `SAST` (15), `Code-Review` (14), `Maintained` (14), `Pinned-Dependencies` (12)

## Syft SBOM Ingestion Observations

1. **Syft omits `metadata.component` from `dependencies[]`:** Across all three directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference for `darnit` (PyPI) and `axios` (npm).
2. **Syft Go scans emit flat SBOMs (`dependencies: []`):** For `ossf/scorecard` (228 Go modules), Syft v1.57.2 emitted zero dependency edges, requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive tiers.
