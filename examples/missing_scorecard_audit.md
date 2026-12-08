# Root-Cause Audit of Missing OpenSSF Scorecard Entries (378 Real Dependencies)

**Snapshot UTC:** `2026-12-08T15:21:18Z` (reconciled 1-to-1 with [`examples/real_ecosystem_benchmark.md`](real_ecosystem_benchmark.md) and [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))

Classifies every transitive dependency without a public Scorecard API score into exact root causes, separating classification-based **candidate upper bounds** from **empirically verified local CLI runs**.

## Go (`ossf/scorecard`) — 76 unscored transitive deps (21 direct GitHub candidates + 36 Go vanity->GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `GO_VANITY_RESOLVES_TO_GITHUB` | 36 | 47% | `cel.dev/expr` (no-gh: vanity ?go-get=1 -> cel-expr/cel-spec); `cloud.google.com/go/auth/oauth2adapt` (no-gh: vanity ?go-get=1 -> googleapis/google-cloud-go); `cloud.google.com/go/auth` (no-gh: vanity ?go-get=1 -> googleapis/google-cloud-go) |
| `LIVE_GITHUB_REPO_UNINDEXED` | 21 | 28% | `github.com/anchore/go-lzo` (anchore/go-lzo: public live repo (stars=3), HTTP 404 in Scorecard API); `github.com/canonical/chisel-manifest` (canonical/chisel-manifest: public live repo (stars=0), HTTP 404 in Scorecard API); `github.com/CycloneDX/cyclonedx-go` (CycloneDX/cyclonedx-go: public live repo (stars=123), HTTP 404 in Scorecard API) |
| `NON_GITHUB_GO_MODULE` | 18 | 24% | `bitbucket.org/creachadair/stringset` (no-gh: non-GitHub Go host (bitbucket.org/creachadair/stringset)); `dario.cat/mergo` (no-gh: non-GitHub Go host (dario.cat/mergo)); `golang.org/x/crypto` (no-gh: non-GitHub Go host (golang.org/x/crypto)) |
| `GITHUB_API_ERROR` | 1 | 1% | `github.com/ayoubfaouzi/pkcs7` (ayoubfaouzi/pkcs7: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1032)>) |

## PyPI (`darnitdevorg/darnit`) — 46 unscored transitive deps (36 direct GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 32 | 70% | `anthropic` (anthropics/anthropic-sdk-python: public live repo (stars=4149), HTTP 404 in Scorecard API); `certifi` (certifi/python-certifi: public live repo (stars=1040), HTTP 404 in Scorecard API); `claude-agent-sdk` (anthropics/claude-agent-sdk-python: public live repo (stars=8748), HTTP 404 in Scorecard API) |
| `NO_GITHUB_VCS_IN_METADATA` | 10 | 22% | `cel-python` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-amber` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-reproducibility` (no-gh: no GitHub URL in registry metadata / SBOM) |
| `REDIRECTED_GITHUB_REPO` | 4 | 9% | `darnit-baseline` (kusari-oss/darnit: redirected -> darnitdevorg/darnit); `darnit-core` (kusari-oss/darnit: redirected -> darnitdevorg/darnit); `darnit-gittuf` (kusari-oss/darnit: redirected -> darnitdevorg/darnit) |

## npm (`axios/axios`) — 9 unscored transitive deps (8 direct GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 7 | 78% | `call-bind-apply-helpers` (ljharb/call-bind-apply-helpers: public live repo (stars=9), HTTP 404 in Scorecard API); `dunder-proto` (es-shims/dunder-proto: public live repo (stars=4), HTTP 404 in Scorecard API); `es-define-property` (ljharb/es-define-property: public live repo (stars=7), HTTP 404 in Scorecard API) |
| `REDIRECTED_GITHUB_REPO` | 1 | 11% | `es-object-atoms` (ljharb/es-object-atoms: redirected -> es-shims/es-object-atoms) |
| `NO_GITHUB_VCS_IN_METADATA` | 1 | 11% | `has-tostringtag` (no-gh: no GitHub URL in registry metadata / SBOM) |

## Candidate Upper Bound vs. Empirical CLI Verification

### 1. Classification-Based Candidate Upper Bound (Not Exhaustively Run via CLI)

- **Total unscored transitive dependencies (exact match across all 3 ecosystems):** `131`
- **Direct GitHub candidates (unindexed live/archived repos + GitHub redirects):** `65/131` (`50%`)
- **Go vanity imports resolving to GitHub via `?go-get=1` (`<meta name="go-import">`):** `36/131` (`27%`)
- **Combined candidate upper bound potentially recoverable via local CLI / redirect / vanity resolution:** `101/131` (`77%`)
- **Non-GitHub VCS / missing registry metadata (not scoreable by GitHub-only Scorecard):** `29/131` (`22%`)

### 2. Empirical Local Scorecard CLI (`v5.7.0`) Verification (4/4 Sampled)

To verify whether `HTTP 404` entries in `api.securityscorecards.dev` are actually scoreable locally, official `scorecard v5.7.0` (`GITHUB_AUTH_TOKEN` set) was run on **4 sampled `LIVE_GITHUB_REPO_UNINDEXED` packages** selected via cross-ecosystem stratification: 2 PyPI dependencies chosen for high fan-in and OSV vulnerability exposure in the initial Flask/Darnit runs (`certifi/python-certifi`, `pallets/werkzeug`), 1 Go module (`CycloneDX/cyclonedx-go`), and 1 npm package (`ljharb/call-bind-apply-helpers`).

| Ecosystem | Repository (API 404) | Local CLI Score | Maintained | Vulnerabilities | Runtime |
| --- | --- | ---: | ---: | ---: | ---: |
| PyPI | `certifi/python-certifi` | 7.3 | 10 | 10 | 70.4s |
| PyPI | `pallets/werkzeug` | 6.0 | 10 | 0 | 85.7s |
| Go | `CycloneDX/cyclonedx-go` | 6.7 | 0 | 10 | 53.9s |
| npm | `ljharb/call-bind-apply-helpers` | 4.0 | 0 | 10 | 17.1s |

**Observed Result:** 4/4 sampled repositories returned complete scores locally (17–86s per repo, surfacing hidden gaps such as `pallets/werkzeug` `Vulnerabilities=0` and `call-bind-apply-helpers` `4.0 / Maintained=0`), confirming local CLI fallback is technically viable for unindexed GitHub repos at the cost of runtime and GitHub API token budget.
