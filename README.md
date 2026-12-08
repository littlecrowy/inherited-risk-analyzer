# Inherited Supply Chain Risk Analyzer

A lightweight, zero-dependency Python tool for measuring **direct vs. inherited (transitive) supply chain risk across open-source ecosystems** from CycloneDX SBOMs using live **PyPI / npm registry resolution**, **OpenSSF Scorecard**, and **OSV.dev** data.

Built as an empirical prototype aligned with the OpenSSF BEAR mentorship topic: *Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*.

## Key Capabilities

- **Order-Independent CycloneDX SBOM Parser (`src/inherited_risk/sbom_parser.py`):** Builds a complete adjacency graph before running shortest-path BFS from `metadata.component`, guaranteeing `DIRECT` (depth = 1) vs. `TRANSITIVE` (depth >= 2) classification is invariant to `dependencies` array ordering and resilient to dependency cycles.
- **Automatic PURL-to-GitHub Resolution (`src/inherited_risk/registry_resolver.py`):** Automatically resolves missing VCS coordinates for `pkg:pypi/...`, `pkg:npm/...`, and `pkg:golang/github.com/...` directly from live PyPI and npm registry APIs (no hardcoded GitHub URLs required).
- **Live OpenSSF Scorecard & OSV.dev Integration (`src/inherited_risk/risk_clients.py`):** Fetches repository security posture, check-level weaknesses, and OSV vulnerability counts per PURL.
- **Cross-Ecosystem Risk Benchmarking (`examples/benchmark.py`):** Compares direct vs. transitive Scorecard coverage, weakest-link risk gaps, recurring failing checks, and OSV vulnerability exposure across ecosystems.

## Cross-Ecosystem Live Benchmark (PyPI vs. npm)

Generated via `PYTHONPATH=src python examples/benchmark.py` against live npm Registry, OpenSSF Scorecard, and OSV.dev APIs:

| Ecosystem | Direct / Transitive Deps | Direct Mean / Transitive Mean (Min) Scorecard | Transitive Scorecard Coverage | Direct / Transitive OSV Vulns | OSV Vulns in Unscored Transitive Deps |
| --- | --- | --- | --- | --- | ---: |
| PyPI (Python Web) | 2 / 6 | 7.4 / 8.23 (min 7.3) | 3/6 (50%) | 8 / 42 | 22 |
| npm (Node.js API) | 2 / 6 | 8.15 / 5.65 (min 2.8) | 6/6 (100%) | 32 / 9 | 0 |

### Key Empirical Findings

1. **Two Distinct Inherited-Risk Failure Modes Across Ecosystems:**
   - **PyPI (`sample_flask_sbom.json`)** exhibits severe **Scorecard coverage blind spots**: 50% (3/6) of transitive packages (`werkzeug`, `jinja2`, `certifi`) returned `HTTP 404` from the public Scorecard API, yet those 3 unscored packages alone carry **22 of 42** transitive OSV vulnerabilities.
   - **npm (`sample_node_sbom.json`, 100% auto-resolved from `registry.npmjs.org`)** exhibits **sharp posture degradation**: high-scoring direct dependencies (mean `8.15`) inherit transitive packages averaging `5.65` with a weakest-link score of **`2.8`** (a `5.35`-point inherited risk gap), and 3 of 6 transitive dependencies score `<= 5` on `Maintained`.
2. **Recurring Weak Transitive Checks (`<= 5`):**
   - **PyPI:** `CII-Best-Practices` (3), `Code-Review` (2), `SAST` (2), `Branch-Protection` (2), `Signed-Releases` (1)
   - **npm:** `CII-Best-Practices` (6), `Fuzzing` (6), `Branch-Protection` (4), `Pinned-Dependencies` (4), `SAST` (3), `Maintained` (3)

See full generated reports in [`examples/ecosystem_comparison.md`](examples/ecosystem_comparison.md), [`examples/sample_report.md`](examples/sample_report.md), and [`examples/sample_node_report.md`](examples/sample_node_report.md).

## Quickstart

```bash
# Run unit tests (Python 3.10+)
PYTHONPATH=src pytest -v

# Analyze a single CycloneDX JSON SBOM
PYTHONPATH=src python -m inherited_risk.cli examples/sample_node_sbom.json \
  --md-out examples/sample_node_report.md

# Run the live PyPI vs. npm cross-ecosystem benchmark
PYTHONPATH=src python examples/benchmark.py
```

## Project Structure

```text
├── examples/
│   ├── benchmark.py               # Live PyPI vs. npm cross-ecosystem benchmark runner
│   ├── ecosystem_comparison.md    # Generated cross-ecosystem empirical comparison
│   ├── sample_flask_sbom.json     # Sample PyPI CycloneDX 1.6 SBOM (root-last ordering)
│   ├── sample_node_sbom.json      # Sample npm CycloneDX 1.6 SBOM (no hardcoded GitHub URLs)
│   ├── sample_report.md           # Generated PyPI report
│   └── sample_node_report.md      # Generated npm report
├── src/inherited_risk/
│   ├── sbom_parser.py             # Order-independent BFS CycloneDX graph parser
│   ├── registry_resolver.py       # Live PyPI, npm, and Go PURL-to-GitHub resolver
│   ├── risk_clients.py            # OpenSSF Scorecard & OSV.dev API clients
│   ├── analyzer.py                # Tiered risk aggregation, check analytics & Markdown renderer
│   └── cli.py                     # CLI entrypoint
└── tests/
    └── test_analyzer.py           # Unit tests (order invariance, cycles, PURL resolution, risk metrics)
```

## License

Apache-2.0
