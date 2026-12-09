# Stratified Scorecard CLI Recovery & API-vs-CLI Comparability Study

- **Snapshot UTC:** `2026-12-09T03:26:16Z`
- **Local Scorecard CLI:** `v5.7.0`
- **Selection rule (exploratory convenience sample, non-random):** First `4` unique `LIVE_GITHUB_REPO_UNINDEXED` repos (case-insensitive alphabetical) per ecosystem (`12` total, without inferring a population-wide recovery rate) + first `2` unique already-API-scored transitive repos per ecosystem (`6` controls).

## 1. Stratified CLI Recovery (12 Unindexed API-404 GitHub Repos)

- **Overall recovery:** `12/12` unique repos (`12` transitive component records).

| Ecosystem | GitHub Repo | Refs in Pilot | Status | CLI Score | Runtime (s) | Lowest CLI Checks (`<= 5`) |
| --- | --- | ---: | --- | ---: | ---: | --- |
| Go (`ossf/scorecard`) | `anchore/go-lzo` | 1 | `OK` | **8.6** | 45.49 | `Branch-Protection=4, CII-Best-Practices=0, Code-Review=5, Contributors=3` |
| Go (`ossf/scorecard`) | `canonical/chisel-manifest` | 1 | `OK` | **4.5** | 16.74 | `CI-Tests=0, CII-Best-Practices=0, Contributors=0, Dependency-Update-Tool=0` |
| Go (`ossf/scorecard`) | `CycloneDX/cyclonedx-go` | 1 | `OK` | **6.7** | 66.11 | `Branch-Protection=3, CII-Best-Practices=0, Code-Review=4, Fuzzing=0` |
| Go (`ossf/scorecard`) | `deitch/magic` | 1 | `OK` | **2.7** | 18.69 | `Branch-Protection=0, CI-Tests=0, CII-Best-Practices=0, Code-Review=1` |
| PyPI (`darnitdevorg/darnit`) | `anthropics/anthropic-sdk-python` | 1 | `OK` | **4.8** | 81.98 | `Branch-Protection=5, CII-Best-Practices=0, Code-Review=0, Dependency-Update-Tool=0` |
| PyPI (`darnitdevorg/darnit`) | `anthropics/claude-agent-sdk-python` | 1 | `OK` | **5.0** | 70.63 | `CII-Best-Practices=0, Code-Review=2, Dependency-Update-Tool=0, Fuzzing=0` |
| PyPI (`darnitdevorg/darnit`) | `astral-sh/ruff` | 1 | `OK` | **6.7** | 152.62 | `Branch-Protection=3, CII-Best-Practices=0, SAST=0, Security-Policy=4` |
| PyPI (`darnitdevorg/darnit`) | `astral-sh/sigstore-models` | 1 | `OK` | **6.4** | 37.14 | `Branch-Protection=0, CII-Best-Practices=0, Code-Review=0, Fuzzing=0` |
| npm (`axios/axios`) | `es-shims/dunder-proto` | 1 | `OK` | **3.9** | 16.77 | `Branch-Protection=0, CII-Best-Practices=0, Code-Review=0, Dependency-Update-Tool=0` |
| npm (`axios/axios`) | `es-shims/math-intrinsics` | 1 | `OK` | **3.9** | 17.2 | `Branch-Protection=0, CII-Best-Practices=0, Code-Review=0, Dependency-Update-Tool=0` |
| npm (`axios/axios`) | `inspect-js/hasOwn` | 1 | `OK` | **4.1** | 18.02 | `Branch-Protection=0, CII-Best-Practices=0, Code-Review=0, Dependency-Update-Tool=0` |
| npm (`axios/axios`) | `ljharb/call-bind-apply-helpers` | 1 | `OK` | **4.0** | 17.11 | `Branch-Protection=1, CII-Best-Practices=0, Code-Review=0, Dependency-Update-Tool=0` |

### Observed Transitive Mean Impact (If Merged Without Separating Collection Modes)

| Pilot Workload | API-Only Scored | API-Only Transitive Mean | + Sampled CLI Recovered | Combined Transitive Mean | Shift |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go (`ossf/scorecard`) | 108/184 | 4.94 | +4 refs | **4.96** | +0.02 |
| PyPI (`darnitdevorg/darnit`) | 69/115 | 6.40 | +4 refs | **6.36** | -0.04 |
| npm (`axios/axios`) | 16/25 | 4.03 | +4 refs | **4.02** | -0.01 |

## 2. Consistent API–CLI Score Differences in Six Matched Repositories

| Ecosystem | GitHub Repo | API Score (`ver` / `date`) | CLI Score (`ver` / `date`) | Delta (`CLI - API`) | Commit Match | Notable Check Deltas |
| --- | --- | --- | --- | ---: | --- | --- |
| Go (`ossf/scorecard`) | `aead/serpent` | 2 (`v5.7.0` / `2026-11-30`) | 2.6 (`v5.7.0` / `2026-12-09`) | **+0.6** | Same | CI-Tests: None->-1; Contributors: None->0; Dependency-Update-Tool: None->0; Vulnerabilities: None->10 |
| Go (`ossf/scorecard`) | `agext/levenshtein` | 1.8 (`v5.7.0` / `2026-11-30`) | 2.5 (`v5.7.0` / `2026-12-09`) | **+0.7** | Same | CI-Tests: None->0; Contributors: None->6; Dependency-Update-Tool: None->0; Vulnerabilities: None->10 |
| PyPI (`darnitdevorg/darnit`) | `agronholm/anyio` | 5.4 (`v5.7.0` / `2026-11-30`) | 6.8 (`v5.7.0` / `2026-12-09`) | **+1.4** | Same | CI-Tests: None->9; Contributors: None->10; Dependency-Update-Tool: None->10; Security-Policy: 0->10 |
| PyPI (`darnitdevorg/darnit`) | `annotated-types/annotated-types` | 5.2 (`v5.7.0` / `2026-11-30`) | 5.3 (`v5.7.0` / `2026-12-09`) | **+0.1** | Same | CI-Tests: None->4; Contributors: None->10; Dependency-Update-Tool: None->0; Vulnerabilities: None->10 |
| npm (`axios/axios`) | `alexindigo/asynckit` | 2 (`v5.7.0` / `2026-11-30`) | 2.7 (`v5.7.0` / `2026-12-09`) | **+0.7** | Same | CI-Tests: None->0; Contributors: None->6; Dependency-Update-Tool: None->0; Vulnerabilities: None->10 |
| npm (`axios/axios`) | `debug-js/debug` | 2.8 (`v5.7.0` / `2026-12-07`) | 3.4 (`v5.7.0` / `2026-12-09`) | **+0.6** | Same | CI-Tests: None->0; Contributors: None->10; Dependency-Update-Tool: None->0; Vulnerabilities: None->10 |

## Methodological Takeaway

- Across all 6 matched control repositories, local CLI runs produced higher aggregate scores than public API responses (`+0.1` to `+1.4`).
- Matching Scorecard version and commit SHA did not eliminate divergence: scan dates differed, individual checks changed between scans (e.g., `agronholm/anyio` `Security-Policy: 0 -> 10`), and public API payloads omitted checks (`CI-Tests`, `Contributors`, `Dependency-Update-Tool`, `Vulnerabilities`) evaluated locally.
- Missing API scores should therefore be reported with explicit coverage and provenance tags (`api` vs. `local_cli`) and matched check subsets rather than merged silently.
