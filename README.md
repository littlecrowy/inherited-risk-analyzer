# Inherited Supply Chain Risk Analyzer

A lightweight, zero-dependency Python tool for measuring **direct vs. inherited (transitive) supply chain risk across Go, PyPI, and npm ecosystems** from real **Anchore Syft** CycloneDX SBOMs using live **PyPI / npm registry resolution**, **OpenSSF Scorecard**, and **OSV.dev** APIs.

Built as an empirical prototype for the OpenSSF BEAR mentorship topic: *Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*.

## Real-World Syft Benchmark (378 Dependencies Across Go, PyPI & npm)

Generated via `PYTHONPATH=src python examples/real_benchmark.py` on **Syft v1.57.2** CycloneDX JSON scans of three live open-source repositories (`ossf/scorecard`, `darnitdevorg/darnit`, and `axios/axios`):

| Target Project (Ecosystem) | Direct / Transitive | Direct / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Direct / Transitive OSV Vulns | Unscored Transitive OSV Vulns | Runtime |
| --- | --- | --- | --- | --- | ---: | ---: |
| Go (`ossf/scorecard`) | 44 / 184 | 5.82 / 4.94 (min 1.8) | 108/184 (59%) | 0 / 1 | 1 | 22.7s |
| PyPI (`darnitdevorg/darnit`) | 9 / 115 | 7.05 / 6.33 (min 3.1) | 70/115 (61%) | 0 / 84 | 0 | 53.5s |
| npm (`axios/axios`) | 1 / 25 | 7.40 / 4.01 (min 2.0) | 17/25 (68%) | 0 / 0 | 0 | 7.7s |

### Key Empirical Findings

1. **Consistent Posture Degradation Across All Three Ecosystems:** Direct dependencies consistently outscore transitive dependencies (`5.82 -> 4.94` in Go, `7.05 -> 6.33` in PyPI, `7.40 -> 4.01` in npm), with weakest-link transitive scores dropping as low as **`1.8`** (Go) and **`2.0`** (npm).
2. **100% Transitive OSV Concentration:** Across all 378 scanned dependencies, **85 of 85** known OSV vulnerabilities (`84` in `darnit`, `1` in `scorecard`) reside exclusively in transitive dependencies (`0` in direct dependencies).
3. **32%–41% Scorecard Coverage Blind Spots:** Between 32% and 41% of transitive dependencies across Go, PyPI, and npm have no public Scorecard API record (`HTTP 404` or non-GitHub VCS), showing why inherited-risk metrics must report coverage gaps alongside score averages.
4. **Real-World Syft v1.57.2 Ingestion Quirks:**
   - Across all three directory scans, `metadata.component.bom-ref` was a synthetic directory hash absent from `dependencies[]`, requiring in-degree-0 root inference (`sbom_parser.py`).
   - For Go (`ossf/scorecard`, 228 modules), Syft emitted `dependencies: []` (zero edges), requiring `go.mod` (`// indirect`) enrichment to recover direct vs. transitive classification.

See full generated reports in [`examples/real_ecosystem_benchmark.md`](examples/real_ecosystem_benchmark.md), [`examples/missing_scorecard_audit.md`](examples/missing_scorecard_audit.md) (root-cause breakdown of all 136 unscored transitive deps + 4/4 local Scorecard v5.7.0 CLI recovery test), [`examples/real_scorecard_report.md`](examples/real_scorecard_report.md), [`examples/real_darnit_report.md`](examples/real_darnit_report.md), and [`examples/real_axios_report.md`](examples/real_axios_report.md).

## Key Capabilities

- **Order-Independent & Syft-Aware CycloneDX Parser (`src/inherited_risk/sbom_parser.py`):** Handles rooted CycloneDX graphs, unrooted Syft directory scans (in-degree-0 inference), flat Go SBOMs (`go.mod` direct/indirect enrichment), array-order invariance, and dependency cycles.
- **Automatic PURL-to-GitHub Resolution (`src/inherited_risk/registry_resolver.py`):** Dynamically resolves `pkg:pypi/...`, `pkg:npm/...`, and `pkg:golang/github.com/...` PURLs against live PyPI and npm registry APIs.
- **Concurrent Scorecard & OSV.dev Evaluation (`src/inherited_risk/analyzer.py`):** Uses `ThreadPoolExecutor` to evaluate hundreds of dependencies in seconds, tracking per-tier means/minimums, coverage gaps, and recurring low-scoring Scorecard checks (`<= 5`).

## Quickstart

```bash
# Run unit tests (Python 3.10+, 8 tests)
PYTHONPATH=src pytest -v

# Analyze any CycloneDX JSON SBOM
PYTHONPATH=src python -m inherited_risk.cli examples/real_sboms/axios_syft.cdx.json \
  --md-out examples/real_axios_report.md

# Re-run the live 378-package Go/PyPI/npm benchmark
PYTHONPATH=src python examples/real_benchmark.py
```

## License

Apache-2.0
