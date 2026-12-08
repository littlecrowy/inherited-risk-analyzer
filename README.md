# Inherited Supply Chain Risk Analyzer

A lightweight, zero-dependency Python proof-of-concept for measuring **direct vs. inherited (transitive) supply chain risk** from CycloneDX SBOMs using live **OpenSSF Scorecard** and **OSV.dev** data.

Built as an exploratory prototype aligned with the OpenSSF BEAR mentorship topic: *Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*.

## Key Features

- **Order-Independent CycloneDX SBOM Parser (`src/inherited_risk/sbom_parser.py`):** Builds a complete adjacency graph before running shortest-path BFS from `metadata.component`, ensuring `DIRECT` (depth = 1) vs. `TRANSITIVE` (depth >= 2) classification is strictly invariant to the ordering of the `dependencies` array and resilient to dependency cycles.
- **Live OpenSSF Scorecard & OSV.dev Integration (`src/inherited_risk/risk_clients.py`):** Uses Python's standard library to query `api.securityscorecards.dev` for repository security scores and `api.osv.dev/v1/querybatch` for known vulnerabilities per PURL.
- **Inherited Risk Aggregation & Reporting (`src/inherited_risk/analyzer.py`):** Splits Scorecard coverage, mean/min security posture, and OSV vulnerability exposure across direct vs. transitive tiers, exporting both JSON and Markdown reports.

## Live Empirical Finding (`examples/sample_flask_sbom.json`)

Running the CLI against a sample Python web application SBOM (`flask` + `requests` as direct dependencies, with `dependencies` deliberately listed root-last):

| Tier | Components | Scored | Mean Scorecard | Min Scorecard | Known OSV Vulns |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct (depth = 1) | 2 | 2 | 7.4 | 7.1 | 8 |
| Transitive (depth >= 2) | 6 | 3 | 8.23 | 7.3 | 42 |

Two notable observations from live API data:
1. **Transitive Vulnerability Amplification:** Transitive dependencies account for **42 of 50 (84%)** known OSV vulnerabilities—more than 5x the direct dependency surface.
2. **Scorecard Coverage Blind Spot:** **50% (3 of 6)** of transitive packages (`pallets/werkzeug`, `pallets/jinja`, `certifi/python-certifi`) returned `HTTP 404` from the public Scorecard API, yet those 3 unscored packages alone carry **22** known OSV vulnerabilities. Measuring inherited risk therefore requires tracking **Scorecard coverage gaps** alongside numerical scores.

See full generated output in [`examples/sample_report.md`](examples/sample_report.md) and [`examples/sample_report.json`](examples/sample_report.json).

## Quickstart

```bash
# Run unit tests (Python 3.10+)
PYTHONPATH=src pytest -v

# Analyze a CycloneDX JSON SBOM against live Scorecard & OSV APIs
PYTHONPATH=src python -m inherited_risk.cli examples/sample_flask_sbom.json \
  --md-out examples/sample_report.md \
  --json-out examples/sample_report.json
```

## Project Structure

```text
├── examples/
│   ├── sample_flask_sbom.json    # Sample CycloneDX 1.6 SBOM (root-last dependency ordering)
│   ├── sample_report.md          # Generated live Markdown report
│   └── sample_report.json        # Generated live JSON report
├── src/inherited_risk/
│   ├── sbom_parser.py            # Order-independent BFS CycloneDX graph parser
│   ├── risk_clients.py           # OpenSSF Scorecard & OSV.dev API clients
│   ├── analyzer.py               # Tiered risk aggregation & Markdown renderer
│   └── cli.py                    # CLI entrypoint
└── tests/
    └── test_analyzer.py          # Unit tests (order invariance, cycles, risk gap, rendering)
```

## License

Apache-2.0
