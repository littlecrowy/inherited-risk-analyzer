# Inherited Supply Chain Risk Analyzer

A lightweight, zero-dependency Python tool for measuring **direct vs. inherited (transitive) supply chain risk across Go, PyPI, and npm ecosystems** from real **Anchore Syft** CycloneDX SBOMs using live **PyPI / npm / Go `?go-get=1` resolution**, **OpenSSF Scorecard**, and **OSV.dev** APIs.

Built as an empirical prototype for the OpenSSF BEAR mentorship topic: *Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*.

## Real-World Syft Benchmark (378 Dependencies Across Go, PyPI & npm)

**Snapshot UTC:** `2026-12-08T14:51:39Z` (single reconciled run saved in [`examples/real_benchmark_snapshot.json`](examples/real_benchmark_snapshot.json))

| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive API Coverage | Unscored Transitive | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |
| --- | --- | --- | --- | ---: | --- | ---: | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 5.95 / 4.94 (min 1.8) | 108/184 (59%) | 76 | 0 / 1 | 1 | 31.9s |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 7.05 / 6.34 (min 3.1) | 71/115 (62%) | 44 | 0 / 84 | 0 | 140.3s |
| npm (`axios/axios`) | 1 / 25 | 7.40 / 4.01 (min 2.0) | 17/25 (68%) | 8 | 0 / 0 | 0 | 16.5s |

### Key Empirical Findings

1. **Consistent Posture Degradation Across All Three Ecosystems:** Direct dependencies consistently outscore transitive dependencies (`5.95 -> 4.94` in Go, `7.05 -> 6.34` in PyPI, `7.40 -> 4.01` in npm), with weakest-link transitive scores dropping to **`1.8`** (Go) and **`2.0`** (npm).
2. **100% Transitive OSV Concentration:** Across all 378 scanned dependencies, **85 of 85** known OSV vulnerabilities (`84` in `darnit`, `1` in `scorecard`) reside exclusively in transitive dependencies (`0` in direct dependencies).
3. **128 Unscored Transitive Entries — Root Causes & Candidate Upper Bound vs. Empirical CLI:**
   - Every table reconciles 1-to-1 (`76 + 44 + 8 = 128` unscored transitive deps): **61/128 (48%)** are direct GitHub candidates (`57` live unindexed repos returning API 404 + `4` GitHub redirects), **37/128 (29%)** are Go vanity imports (`cel.dev/expr`, `cloud.google.com/go/...`) that resolve to GitHub via `?go-get=1` (`<meta name="go-import">`), **26/128 (20%)** are non-GitHub VCS (`golang.org/x/*`, `bitbucket.org/*`) or missing registry metadata, and **4/128 (3%)** hit GitHub metadata API timeouts.
   - Combined, **98/128 (77%)** represent a classification-based **candidate upper bound** potentially recoverable by local CLI + redirect + Go vanity resolution.
   - **Empirical verification (`scorecard v5.7.0`):** Running the local CLI on **4 sampled API-404 repos** (`certifi/python-certifi`: `7.3`, `pallets/werkzeug`: `6.0`, `CycloneDX/cyclonedx-go`: `6.7`, `ljharb/call-bind-apply-helpers`: `4.0`) recovered **4/4** in 17–86s per repo.
4. **Real-World Syft v1.57.2 Ingestion Quirks:**
   - Across all three directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference (`sbom_parser.py`).
   - For Go (`ossf/scorecard`, 228 modules), Syft emitted `dependencies: []` (zero edges), requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive classification.

See full generated reports in [`examples/real_ecosystem_benchmark.md`](examples/real_ecosystem_benchmark.md), [`examples/missing_scorecard_audit.md`](examples/missing_scorecard_audit.md), [`examples/real_benchmark_snapshot.json`](examples/real_benchmark_snapshot.json), [`examples/real_scorecard_report.md`](examples/real_scorecard_report.md), [`examples/real_darnit_report.md`](examples/real_darnit_report.md), and [`examples/real_axios_report.md`](examples/real_axios_report.md).

## Key Capabilities

- **Order-Independent & Syft-Aware CycloneDX Parser (`src/inherited_risk/sbom_parser.py`):** Handles rooted CycloneDX graphs, unrooted Syft directory scans (in-degree-0 inference), flat Go SBOMs (`go.mod` direct/indirect enrichment), array-order invariance, and dependency cycles.
- **Automatic PURL & Go Vanity Resolution (`src/inherited_risk/registry_resolver.py`):** Dynamically resolves `pkg:pypi/...`, `pkg:npm/...`, `pkg:golang/github.com/...`, and Go `?go-get=1` `<meta name="go-import">` vanity paths to GitHub repositories.
- **Concurrent Scorecard & OSV.dev Evaluation (`src/inherited_risk/analyzer.py`, `risk_clients.py`):** Uses `ThreadPoolExecutor` with HTTP/network retries to evaluate hundreds of dependencies reliably, tracking per-tier means/minimums, coverage gaps, and recurring low-scoring checks (`<= 5`).

## Quickstart

```bash
# Run unit tests (Python 3.10+, 9 tests)
PYTHONPATH=src pytest -v

# Analyze any CycloneDX JSON SBOM
PYTHONPATH=src python -m inherited_risk.cli examples/real_sboms/axios_syft.cdx.json \
  --md-out examples/real_axios_report.md

# Re-run the single-snapshot 378-package benchmark + 404 root-cause audit
PYTHONPATH=src python examples/audit_missing_scorecards.py
```

## License

Apache-2.0
