# Inherited Supply Chain Risk Report: `sample-web-app`

## Direct vs. Transitive (Inherited) Summary

| Tier | Components | Scored | Mean Scorecard | Min Scorecard | Known OSV Vulns |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct (depth = 1) | 2 | 2 | 7.4 | 7.1 | 8 |
| Transitive (depth >= 2) | 6 | 3 | 8.23 | 7.3 | 42 |

- **Inherited Risk Gap (Direct Mean - Transitive Min):** `0.1`

## Component Breakdown

| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `certifi` | `2023.7.22` | TRANSITIVE | 2 | `certifi/python-certifi` | N/A (HTTP 404) | 4 |
| `flask` | `3.0.3` | DIRECT | 1 | `pallets/flask` | 7.1 | 2 |
| `idna` | `3.4` | TRANSITIVE | 2 | `kjd/idna` | 8.7 | 4 |
| `jinja2` | `3.1.4` | TRANSITIVE | 2 | `pallets/jinja` | N/A (HTTP 404) | 6 |
| `markupsafe` | `2.1.5` | TRANSITIVE | 3 | `pallets/markupsafe` | 7.3 | 0 |
| `requests` | `2.31.0` | DIRECT | 1 | `psf/requests` | 7.7 | 6 |
| `urllib3` | `2.0.7` | TRANSITIVE | 2 | `urllib3/urllib3` | 8.7 | 16 |
| `werkzeug` | `3.0.3` | TRANSITIVE | 2 | `pallets/werkzeug` | N/A (HTTP 404) | 12 |
