# Cross-Ecosystem Inherited Supply Chain Risk Benchmark (PyPI vs. npm)

All GitHub repository coordinates for the npm SBOM were resolved automatically from the live npm Registry API (zero hardcoded VCS URLs), then queried against live OpenSSF Scorecard and OSV.dev APIs.

| Ecosystem | Direct / Transitive Deps | Direct Mean / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Direct / Transitive OSV Vulns | OSV Vulns in Unscored Transitive Deps |
| --- | --- | --- | --- | --- | ---: |
| PyPI (Python Web) | 2 / 6 | 7.4 / 8.23 (min 7.3) | 3/6 (50%) | 8 / 42 | 22 |
| npm (Node.js API) | 2 / 6 | 8.15 / 5.65 (min 2.8) | 6/6 (100%) | 32 / 9 | 0 |

## Recurring Weak Transitive Checks

- **PyPI (Python Web)** most frequent low-scoring transitive Scorecard checks (<= 5): `CII-Best-Practices` (3), `Code-Review` (2), `SAST` (2), `Branch-Protection` (2), `Signed-Releases` (1)
- **npm (Node.js API)** most frequent low-scoring transitive Scorecard checks (<= 5): `CII-Best-Practices` (6), `Fuzzing` (6), `Branch-Protection` (4), `Pinned-Dependencies` (4), `SAST` (3), `Maintained` (3)
