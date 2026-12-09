# Inherited Supply Chain Risk Analyzer

An exploratory Python prototype for **measuring inherited supply chain risk under incomplete security data**, pairing **Anchore Syft** CycloneDX SBOMs with **OpenSSF Scorecard**, **OSV.dev**, and manifest/registry provenance checks.

> **Status:** Independent exploratory prototype built to investigate data coverage, dependency-root effects, and measurement comparability ahead of the OpenSSF BEAR Winter 2027 mentorship (*Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*), designed to be refined collaboratively with mentors and the fellow mentee.

### Quick Start (Offline Replay in <1 Minute)

```bash
git clone https://github.com/littlecrowy/inherited-risk-analyzer.git
cd inherited-risk-analyzer
python -m pip install -e ".[dev]"
pytest -v && python examples/replay_snapshot.py
```

---

## 1. Research Question

**Core question:** *How robust are inherited supply-chain risk measurements to incomplete security data and dependency graph construction choices?*

When measuring whether projects with strong security posture depend on weaker transitive software, how much do incomplete OpenSSF Scorecard data, missing OSV query responses, API-vs-CLI measurement differences, and SBOM root/edge reconstruction alter the resulting estimates—and which conclusions remain robust under worst-case missingness?

---

## 2. Pilot Findings & Missing-Data Sensitivity

In three pilot workloads scanned with **Anchore Syft `v1.57.2`** (`Snapshot UTC: 2026-12-08T15:21:18Z`, saved in [`examples/real_benchmark_snapshot.json`](examples/real_benchmark_snapshot.json)):

| Workload (Ecosystem) | Direct / Transitive | Direct / Transitive Observed Mean (Min) Scorecard | Transitive API Coverage | Unscored Transitive | Transitive OSV Coverage | Direct / Transitive OSV Hits |
| --- | --- | --- | --- | ---: | --- | --- |
| `ossf/scorecard` (Go) | 44 / 184 | 5.95 / 4.94 (min 1.8) | 108/184 (59%) | 76 | 184/184 (100%) | 0 / 1 |
| `darnitdevorg/darnit` (PyPI) | 9 / 115 | 7.05 / 6.40 (min 3.1) | 69/115 (60%) | 46 | 115/115 (100%) | 0 / 84 |
| `axios/axios` (npm) | 1 / 25 | 7.40 / 4.03 (min 2.0) | 16/25 (64%) | 9 | 25/25 (100%) | 0 / 0 |

In the three pilot workloads, observed transitive dependencies had lower mean Scorecard scores than observed direct dependencies, and all 85 OSV findings occurred in transitive tiers. However, coverage varied substantially, and three single-workload samples are insufficient for ecosystem-wide inference.

### Sensitivity Bounds (`[0, 10]` Worst-Case / Best-Case Analysis)

Replayed offline in [`examples/sensitivity_analysis.md`](examples/sensitivity_analysis.md):

| Workload | Direct Scored (Cov) | Direct `[Lower, Upper]` | Transitive Scored (Cov) | Transitive `[Lower, Upper]` | Drop Robust? |
| --- | --- | --- | --- | --- | --- |
| `ossf/scorecard` (Go) | 25/44 (57%) | `[3.38, 7.70]` | 108/184 (59%) | `[2.90, 7.03]` | `False` |
| `darnitdevorg/darnit` (PyPI) | 2/9 (22%) | `[1.57, 9.34]` | 69/115 (60%) | `[3.84, 7.84]` | `False` |
| `axios/axios` (npm) | 1/1 (100%) | `[7.40, 7.40]` | 16/25 (64%) | `[2.58, 6.18]` | `True` |

- **Sensitive (`darnitdevorg/darnit`, PyPI):** With only `2/9` (22%) direct dependencies scored (observed mean `7.05`), missing direct scores easily reverse the ordering (e.g., if the 7 missing direct dependencies average `5.0`, the full direct mean becomes `5.46 < 6.40`).
- **Axios (`npm`) Root-Selection Correction (`ROOT = axios` vs. directory root):** In the unrooted Syft directory scan above (`131/324` = `40.4%` unscored transitive across the three pilots), `axios` itself (`7.40`) was treated as the sole `DIRECT` dependency (`25` transitive, `[2.58, 6.18]`, `drop robust = True`). Re-anchoring the SBOM through the unified pipeline (`analyze_sbom(..., root_component_name="axios")` / CLI `--root-name axios`) yields `1` `ROOT` (`7.40`), `3` `DIRECT` dependencies (`follow-redirects` `5.7`, `form-data` `4.2`, `https-proxy-agent` `3.9`; `3/3` scored, mean **`4.60`**), and `22` `TRANSITIVE` dependencies (`13/22` scored, mean **`3.89`**, deterministic bounds **`[2.30, 6.39]`**; updated three-pilot total: **`131/321` = `40.8%`** unscored transitive). Under corrected root classification:
  - **Direct vs. Transitive (`4.60` vs. `[2.30, 6.39]`):** **Not robust (`False`)** — if the `9` unscored transitive dependencies average above `5.62`, ordering flips.
  - **Root vs. Transitive (`7.40` vs. `[2.30, 6.39]`):** **Robust (`True`)**, illustrating RQ2 (`7.40 >= 7.0` root depending on `1/3` weak direct dependency `https-proxy-agent` = `3.9`, and `9/13` [`69.2%`] scored transitive dependencies `<= 4.0`, i.e., `9/22` [`40.9%`] confirmed across all transitive dependencies or `40.9%–81.8%` accounting for the `9` unscored entries).
  - *Note:* `[0, 10]` intervals are deterministic mathematical worst-case/best-case bounds, not statistical confidence intervals.

### Root Causes of the 131 Unscored Transitive Entries (`76 + 46 + 9`) & CLI Comparability

Full breakdown in [`examples/missing_scorecard_audit.md`](examples/missing_scorecard_audit.md) and [`examples/cli_recovery_and_comparability.md`](examples/cli_recovery_and_comparability.md):
- **Candidate upper bound (classification estimate, not exhaustively executed):** `65/131 (50%)` direct GitHub candidates (`60` live unindexed repos returning API 404 + `5` GitHub redirects), `36/131 (27%)` Go vanity imports resolving to GitHub via `?go-get=1` (`<meta name="go-import">`), `29/131 (22%)` non-GitHub VCS (`golang.org/x/*`, `bitbucket.org/*`) or missing registry metadata, and `1/131 (1%)` GitHub metadata SSL timeout. Combined candidate upper bound: `101/131 (77%)`.
- **Exploratory CLI convenience sample (`12/12` sampled repos, non-random):** Running local `scorecard v5.7.0` on the first `4` alphabetical `LIVE_GITHUB_REPO_UNINDEXED` repos per ecosystem (`12` total) recovered **`12/12`** scores (`2.7`–`8.6`, `12.6s`–`152.6s` per repo). Because selection is alphabetical rather than random stratified sampling, this convenience sample demonstrates feasibility without estimating a population-wide recovery rate across all `101` candidates.
- **Consistent API–CLI Score Differences in Six Matched Repositories (`+0.1` to `+1.4` across `6/6` controls):** Running local `scorecard v5.7.0` on `6` already-API-scored transitive control repos (`2` per ecosystem) produced higher local scores on all `6/6` repos (`+0.1` on `annotated-types/annotated-types`, `+0.6` on `aead/serpent` and `debug-js/debug`, `+0.7` on `agext/levenshtein` and `alexindigo/asynckit`, `+1.4` on `agronholm/anyio`). Even at matching `v5.7.0` version and commit SHAs, scan dates differed, individual checks changed (`agronholm/anyio` `Security-Policy: 0 -> 10`), and public API responses omitted `CI-Tests`, `Contributors`, `Dependency-Update-Tool`, and `Vulnerabilities`. API and local CLI scores should therefore carry provenance tags and matched check subsets rather than being pooled silently.

---

## 3. Methodology & Classification Provenance

1. **Order-Independent Graph Parsing & Unified Root Selection (`src/inherited_risk/sbom_parser.py`, `analyzer.py`, `cli.py`):** Supports `--root-name`, `--root-purl`, and `--root-bom-ref` to evaluate `ROOT` (`depth=0`) alongside `DIRECT`/`TRANSITIVE` tiers, and records `classification_source` per node:
   - `explicit_root_bfs`: BFS anchored at an explicitly specified component inside an unrooted directory scan (ignoring synthetic directory hashes).
   - `cyclonedx_root_bfs`: Shortest-path BFS from `metadata.component` when present in `dependencies[]` (resilient to cycles and array reordering).
   - `in_degree_heuristic`: Used for Syft directory scans (`darnit`, `axios`) where `metadata.component` is a synthetic directory hash absent from `dependencies[]`.
   - `gomod_manifest_inference`: Used for Syft Go scans (`ossf/scorecard`, 228 modules) where Syft `v1.57.2` emits `dependencies: []`; `// indirect` entries are labeled `TRANSITIVE` with `min_depth: null` rather than assuming depth 2.
2. **Dynamic Repo Resolution (`src/inherited_risk/registry_resolver.py`):** Resolves `pkg:pypi/...`, `pkg:npm/...`, `pkg:golang/github.com/...`, and Go `?go-get=1` vanity imports to GitHub coordinates.
3. **Explicit Error Isolation (`src/inherited_risk/risk_clients.py`, `analyzer.py`):** `fetch_osv_batch()` returns structured `OsvQueryResult(status="OK"|"ERROR")` records so failed/timed-out queries are never miscounted as `0` vulnerabilities, and reports surface dual **Scorecard + OSV coverage**.
4. **GUAC `v1.1.0` Ingestion Reconciliation (`src/inherited_risk/guac_client.py`, [`examples/guac_reconciliation.md`](examples/guac_reconciliation.md)):** Tested real Syft `v1.57.2` SBOMs (`axios`, `darnit`, `ossf/scorecard`) and `ossf/wg-bear#56` ordering variants against isolated `guacgql` / `guacone` `v1.1.0` instances:
   - Unmodified Syft `specVersion: "1.7"` SBOMs failed ingestion (`0` `HasSBOM` / `0` `IsDependency`) while `guacone` still exited `0`.
   - When normalized to `specVersion: "1.6"`, GUAC linked every package (`27` in `axios`, `125` in `darnit`, `229` in `ossf/scorecard`) to the synthetic `guac:cdx/...` root with `UNKNOWN` and `0` `INDIRECT` edges (matching all `26`/`124`/`228` library packages parsed by `sbom_parser.py` plus `1` `type: file` lockfile node per scan).
   - Reversing `dependencies[]` on rooted `axios` (`INDIRECT: 9 -> 0`, `UNKNOWN: 19 -> 24`) and the 4-node `#56` reproducer (`INDIRECT: 2 -> 0`, `UNKNOWN: 0 -> 3`) reproduced `ossf/wg-bear#56` on released GUAC `v1.1.0`.

---

## 4. Dataset Provenance & Offline Reproducibility

All input artifacts needed for a clean-clone reproduction are committed under [`examples/real_sboms/`](examples/real_sboms/):
- `ossf_scorecard_syft.cdx.json` + `ossf_scorecard.go.mod` (from `ossf/scorecard`, scanned with Syft `v1.57.2`)
- `darnit_syft.cdx.json` + `darnit.pyproject.toml` (from `darnitdevorg/darnit`, scanned with Syft `v1.57.2`)
- `axios_syft.cdx.json` (from `axios/axios` lockfile, `axios` placed as sole direct dependency root)

### Offline Verification (Zero Network Calls)

```bash
git clone https://github.com/littlecrowy/inherited-risk-analyzer.git
cd inherited-risk-analyzer
PYTHONPATH=src python -m pytest -v
PYTHONPATH=src python examples/replay_snapshot.py
PYTHONPATH=src python examples/guac_reconcile.py --replay
```

### Live Re-Collection (Networked)

```bash
PYTHONPATH=src python examples/audit_missing_scorecards.py
```

---

## 5. Threats to Validity

1. **Single-workload pilot:** One workload per ecosystem (`scorecard`, `darnit`, `axios`) cannot separate ecosystem characteristics from repository-specific quirks. Note also that the `axios` lockfile places `axios` itself as the sole direct dependency (modeling a downstream app installing `axios`).
2. **Runtime vs. dev/test dependency mixing:** Syft directory scans ingest full lockfiles (`uv.lock`, `package-lock.json`). In `darnit`, `filelock` (36) and `virtualenv` (35) account for `71/84` (84.5%) of transitive OSV hits, alongside test/lint tools (`pytest`, `mypy`, `coverage`) present in the SBOM. Separating runtime-only vs. dev dependencies is a priority next experiment.
3. **Heuristic root & depth inference:** When SBOM root edges are missing (`in_degree_heuristic`), a true direct dependency that is also depended on by another package will be misclassified as `TRANSITIVE`; similarly, `go.mod` `// indirect` cannot recover exact depth (`min_depth` is kept `null`).
4. **API–CLI comparability:** Verified in [`examples/cli_recovery_and_comparability.md`](examples/cli_recovery_and_comparability.md): across `6/6` matched control repos, local CLI runs scored `+0.1` to `+1.4` higher than public `api.securityscorecards.dev` responses; differing scan dates, check availability (`Security-Policy` update on `anyio`), and API check omissions (`CI-Tests`, `Contributors`, `Dependency-Update-Tool`, `Vulnerabilities`) all contribute.
5. **Advisory count vs. posture & duplication:** Scorecard posture, OSV advisory matches (not runtime reachability), dependency exposure scope, and data uncertainty are kept separate rather than collapsed into an unvalidated composite score; monorepo duplication (multiple packages mapping to one GitHub repo) requires reporting both per-dependency and per-unique-repository counts.

---

## 6. Proposed Next Steps (Collaborative Mentorship Plan)

1. **Runtime vs. Dev/Test Isolation Experiment:** Compare full-repo Syft scans against runtime-only installs on `darnit` and npm workloads to measure how much OSV/Scorecard risk disappears when dev dependencies are excluded.
2. **Stratified Sampling & Exhaustive CLI Calibration:** Partner with mentors and the fellow mentee on stratified sampling across PyPI, npm, and Go (building on `ossf/wg-bear#44`) and measure API-vs-CLI score drift across already-indexed repositories before combining sources.

## License

Apache-2.0
