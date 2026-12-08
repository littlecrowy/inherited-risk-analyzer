# Root-Cause Audit of Missing OpenSSF Scorecard Entries (378 Real Dependencies)

**Snapshot UTC:** `2026-12-08T14:51:39Z` (reconciled 1-to-1 with [`examples/real_ecosystem_benchmark.md`](real_ecosystem_benchmark.md) and [`examples/real_benchmark_snapshot.json`](real_benchmark_snapshot.json))

Classifies every transitive dependency without a public Scorecard API score into exact root causes, separating classification-based **candidate upper bounds** from **empirically verified local CLI runs**.

## Go (`ossf/scorecard`) — 76 unscored transitive deps (21 direct GitHub candidates + 37 Go vanity->GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `GO_VANITY_RESOLVES_TO_GITHUB` | 37 | 49% | `cel.dev/expr` (no-gh: vanity ?go-get=1 -> cel-expr/cel-spec); `cloud.google.com/go/auth/oauth2adapt` (no-gh: vanity ?go-get=1 -> googleapis/google-cloud-go); `cloud.google.com/go/auth` (no-gh: vanity ?go-get=1 -> googleapis/google-cloud-go) |
| `LIVE_GITHUB_REPO_UNINDEXED` | 21 | 28% | `github.com/anchore/go-lzo` (anchore/go-lzo: public live repo (stars=3), HTTP 404 in Scorecard API); `github.com/ayoubfaouzi/pkcs7` (ayoubfaouzi/pkcs7: public live repo (stars=0), HTTP 404 in Scorecard API); `github.com/canonical/chisel-manifest` (canonical/chisel-manifest: public live repo (stars=0), HTTP 404 in Scorecard API) |
| `NON_GITHUB_GO_MODULE` | 17 | 22% | `bitbucket.org/creachadair/stringset` (no-gh: non-GitHub Go host (bitbucket.org/creachadair/stringset)); `golang.org/x/crypto` (no-gh: non-GitHub Go host (golang.org/x/crypto)); `golang.org/x/mod` (no-gh: non-GitHub Go host (golang.org/x/mod)) |
| `GITHUB_API_ERROR` | 1 | 1% | `github.com/elliotwutingfeng/asciiset` (elliotwutingfeng/asciiset: The read operation timed out) |

## PyPI (`darnitdevorg/darnit`) — 44 unscored transitive deps (32 direct GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 29 | 66% | `anthropic` (anthropics/anthropic-sdk-python: public live repo (stars=4149), HTTP 404 in Scorecard API); `certifi` (certifi/python-certifi: public live repo (stars=1040), HTTP 404 in Scorecard API); `claude-agent-sdk` (anthropics/claude-agent-sdk-python: public live repo (stars=8748), HTTP 404 in Scorecard API) |
| `NO_GITHUB_VCS_IN_METADATA` | 9 | 20% | `cel-python` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-amber` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-reproducibility` (no-gh: no GitHub URL in registry metadata / SBOM) |
| `REDIRECTED_GITHUB_REPO` | 3 | 7% | `darnit-baseline` (kusari-oss/darnit: redirected -> darnitdevorg/darnit); `darnit-core` (kusari-oss/darnit: redirected -> darnitdevorg/darnit); `sigstore-rekor-types` (trailofbits/sigstore-rekor-types: redirected -> sigstore/sigstore-rekor-types) |
| `GITHUB_API_ERROR` | 3 | 7% | `darnit-gittuf` (kusari-oss/darnit: The read operation timed out); `sigstore-models` (astral-sh/sigstore-models: The read operation timed out); `typing-inspection` (pydantic/typing-inspection: The read operation timed out) |

## npm (`axios/axios`) — 8 unscored transitive deps (8 direct GitHub candidates)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 7 | 88% | `call-bind-apply-helpers` (ljharb/call-bind-apply-helpers: public live repo (stars=9), HTTP 404 in Scorecard API); `dunder-proto` (es-shims/dunder-proto: public live repo (stars=4), HTTP 404 in Scorecard API); `es-define-property` (ljharb/es-define-property: public live repo (stars=7), HTTP 404 in Scorecard API) |
| `REDIRECTED_GITHUB_REPO` | 1 | 12% | `es-object-atoms` (ljharb/es-object-atoms: redirected -> es-shims/es-object-atoms) |

## Candidate Upper Bound vs. Empirical CLI Verification

### 1. Classification-Based Candidate Upper Bound (Not Exhaustively Run via CLI)

- **Total unscored transitive dependencies (exact match across all 3 ecosystems):** `128`
- **Direct GitHub candidates (unindexed live/archived repos + GitHub redirects):** `61/128` (`48%`)
- **Go vanity imports resolving to GitHub via `?go-get=1` (`<meta name="go-import">`):** `37/128` (`29%`)
- **Combined candidate upper bound potentially recoverable via local CLI / redirect / vanity resolution:** `98/128` (`77%`)
- **Non-GitHub VCS / missing registry metadata (not scoreable by GitHub-only Scorecard):** `26/128` (`20%`)

### 2. Empirical Local Scorecard CLI (`v5.7.0`) Verification (4/4 Sampled)

To verify whether `HTTP 404` entries in `api.securityscorecards.dev` are actually scoreable locally, official `scorecard v5.7.0` (`GITHUB_AUTH_TOKEN` set) was run on **4 sampled `LIVE_GITHUB_REPO_UNINDEXED` packages** selected via cross-ecosystem stratification: 2 PyPI dependencies chosen for high fan-in and OSV vulnerability exposure in the initial Flask/Darnit runs (`certifi/python-certifi`, `pallets/werkzeug`), 1 Go module (`CycloneDX/cyclonedx-go`), and 1 npm package (`ljharb/call-bind-apply-helpers`).

| Ecosystem | Repository (API 404) | Local CLI Score | Maintained | Vulnerabilities | Runtime |
| --- | --- | ---: | ---: | ---: | ---: |
| PyPI | `certifi/python-certifi` | 7.3 | 10 | 10 | 70.4s |
| PyPI | `pallets/werkzeug` | 6.0 | 10 | 0 | 85.7s |
| Go | `CycloneDX/cyclonedx-go` | 6.7 | 0 | 10 | 53.9s |
| npm | `ljharb/call-bind-apply-helpers` | 4.0 | 0 | 10 | 17.1s |

**Observed Result:** 4/4 sampled repositories returned complete scores locally (17–86s per repo, surfacing hidden gaps such as `pallets/werkzeug` `Vulnerabilities=0` and `call-bind-apply-helpers` `4.0 / Maintained=0`), confirming local CLI fallback is technically viable for unindexed GitHub repos at the cost of runtime and GitHub API token budget.
