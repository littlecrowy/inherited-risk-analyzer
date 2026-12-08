# Real-World Syft CycloneDX Benchmark Across Go, PyPI, and npm

**Snapshot UTC:** `2026-12-08T15:21:18Z` (single reconciled run saved in [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))

Scanned **378 real open-source dependencies** using **Anchore Syft v1.57.2** (`syft scan -o cyclonedx-json`) across three repositories (`ossf/scorecard`, `darnitdevorg/darnit`, and `axios/axios`), resolving GitHub coordinates dynamically from PURLs/registries and querying live OpenSSF Scorecard and OSV.dev APIs.

| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Unscored Transitive | Transitive OSV Coverage | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |
| --- | --- | --- | --- | ---: | --- | --- | ---: | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 5.95 / 4.94 (min 1.8) | 108/184 (59%) | 76 | 184/184 (100%) | 0 / 1 | 1 | 29.1s |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 7.05 / 6.4 (min 3.1) | 69/115 (60%) | 46 | 115/115 (100%) | 0 / 84 | 0 | 77.3s |
| npm (`axios/axios`) | 1 / 25 | 7.4 / 4.03 (min 2) | 16/25 (64%) | 9 | 25/25 (100%) | 0 / 0 | 0 | 30.4s |

## Most Frequent Weak Transitive Checks (`<= 5`)

- **Go (`ossf/scorecard`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (108), `SAST` (85), `Fuzzing` (80), `Security-Policy` (67), `Maintained` (66), `Code-Review` (60)
- **PyPI (`darnitdevorg/darnit`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (68), `SAST` (51), `Pinned-Dependencies` (41), `Code-Review` (36), `Fuzzing` (34), `Token-Permissions` (32)
- **npm (`axios/axios`)** top low-scoring transitive checks (`<= 5`): `CII-Best-Practices` (16), `Fuzzing` (16), `SAST` (14), `Code-Review` (13), `Maintained` (13), `Pinned-Dependencies` (11)

## Syft SBOM Ingestion Observations

1. **Syft omits `metadata.component` from `dependencies[]`:** Across all three directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference for `darnit` (PyPI) and `axios` (npm).
2. **Syft Go scans emit flat SBOMs (`dependencies: []`):** For `ossf/scorecard` (228 Go modules), Syft v1.57.2 emitted zero dependency edges, requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive tiers.
