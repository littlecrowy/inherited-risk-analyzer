# Inherited Supply Chain Risk Report: `sample-node-api`

## Direct vs. Transitive (Inherited) Summary

| Tier | Components | Scored | Mean Scorecard | Min Scorecard | Known OSV Vulns |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct (depth = 1) | 2 | 2 | 8.15 | 7.4 | 32 |
| Transitive (depth >= 2) | 6 | 6 | 5.65 | 2.8 | 9 |

- **Inherited Risk Gap (Direct Mean - Transitive Min):** `5.35`

## Component Breakdown

| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `axios` | `1.6.8` | DIRECT | 1 | `axios/axios` | 7.4 | 31 |
| `body-parser` | `1.20.2` | TRANSITIVE | 2 | `expressjs/body-parser` | 7.9 | 3 |
| `debug` | `2.6.9` | TRANSITIVE | 3 | `debug-js/debug` | 2.8 | 0 |
| `express` | `4.19.2` | DIRECT | 1 | `expressjs/express` | 8.9 | 1 |
| `follow-redirects` | `1.15.6` | TRANSITIVE | 2 | `follow-redirects/follow-redirects` | 5.7 | 1 |
| `ms` | `2.0.0` | TRANSITIVE | 4 | `vercel/ms` | 5.0 | 0 |
| `qs` | `6.11.0` | TRANSITIVE | 2 | `ljharb/qs` | 5.8 | 4 |
| `send` | `0.18.0` | TRANSITIVE | 2 | `pillarjs/send` | 6.7 | 1 |
