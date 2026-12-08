# Root-Cause Audit of Missing OpenSSF Scorecard Entries (378 Real Dependencies)

Classifies every transitive dependency without a public Scorecard API score into exact root causes to determine what proportion is recoverable via local Scorecard CLI execution vs. non-GitHub VCS / metadata gaps.

## Go (`ossf/scorecard`) — 78 unscored transitive deps (19 recoverable via local CLI/redirect)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `NON_GITHUB_GO_MODULE` | 54 | 69% | `bitbucket.org/creachadair/stringset` (no-gh: non-GitHub Go vanity/host path (bitbucket.org/creachadair/stringset)); `cel.dev/expr` (no-gh: non-GitHub Go vanity/host path (cel.dev/expr)); `cloud.google.com/go/auth/oauth2adapt` (no-gh: non-GitHub Go vanity/host path (cloud.google.com/go/auth/oauth2adapt)) |
| `LIVE_GITHUB_REPO_UNINDEXED` | 19 | 24% | `github.com/anchore/go-lzo` (anchore/go-lzo: public live repo (stars=3), HTTP 404 in Scorecard API); `github.com/canonical/chisel-manifest` (canonical/chisel-manifest: public live repo (stars=0), HTTP 404 in Scorecard API); `github.com/CycloneDX/cyclonedx-go` (CycloneDX/cyclonedx-go: public live repo (stars=122), HTTP 404 in Scorecard API) |
| `SCORECARD_API_OTHER_ERROR` | 3 | 4% | `github.com/ayoubfaouzi/pkcs7` (ayoubfaouzi/pkcs7: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1032)>); `github.com/Masterminds/semver/v3` (Masterminds/semver: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1032)>); `github.com/segmentio/asm` (segmentio/asm: The read operation timed out) |
| `GITHUB_API_ERROR` | 2 | 3% | `github.com/rust-secure-code/go-rustaudit` (rust-secure-code/go-rustaudit: The read operation timed out); `github.com/tonistiigi/go-csvvalue` (tonistiigi/go-csvvalue: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1032)>) |

## PyPI (`darnitdevorg/darnit`) — 50 unscored transitive deps (33 recoverable via local CLI/redirect)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 32 | 64% | `anthropic` (anthropics/anthropic-sdk-python: public live repo (stars=4149), HTTP 404 in Scorecard API); `certifi` (certifi/python-certifi: public live repo (stars=1040), HTTP 404 in Scorecard API); `claude-agent-sdk` (anthropics/claude-agent-sdk-python: public live repo (stars=8748), HTTP 404 in Scorecard API) |
| `NO_GITHUB_VCS_IN_METADATA` | 12 | 24% | `cel-python` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-amber` (no-gh: no GitHub URL in registry metadata / SBOM); `darnit-baseline` (no-gh: no GitHub URL in registry metadata / SBOM) |
| `SCORECARD_API_OTHER_ERROR` | 4 | 8% | `anyio` (agronholm/anyio: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1032)>); `lark` (lark-parser/lark: The read operation timed out); `platformdirs` (tox-dev/platformdirs: <urlopen error _ssl.c:1015: The handshake operation timed out>) |
| `GITHUB_API_ERROR` | 1 | 2% | `darnit-gittuf` (kusari-oss/darnit: The read operation timed out) |
| `REDIRECTED_GITHUB_REPO` | 1 | 2% | `sigstore-rekor-types` (trailofbits/sigstore-rekor-types: redirected -> sigstore/sigstore-rekor-types) |

## npm (`axios/axios`) — 8 unscored transitive deps (8 recoverable via local CLI/redirect)

| Root Cause Bucket | Count | Share | Example Packages |
| --- | ---: | ---: | --- |
| `LIVE_GITHUB_REPO_UNINDEXED` | 7 | 88% | `call-bind-apply-helpers` (ljharb/call-bind-apply-helpers: public live repo (stars=9), HTTP 404 in Scorecard API); `dunder-proto` (es-shims/dunder-proto: public live repo (stars=4), HTTP 404 in Scorecard API); `es-define-property` (ljharb/es-define-property: public live repo (stars=7), HTTP 404 in Scorecard API) |
| `REDIRECTED_GITHUB_REPO` | 1 | 12% | `es-object-atoms` (ljharb/es-object-atoms: redirected -> es-shims/es-object-atoms) |

## Aggregate Root-Cause Breakdown Across All 3 Ecosystems

- **Total unscored transitive dependencies:** `136`
- **Recoverable via local Scorecard CLI or GitHub redirect resolution:** `60/136` (`44%`)
- **Non-GitHub VCS / missing metadata (cannot be scored by GitHub-only Scorecard):** `66/136`

## Local Scorecard CLI v5.7.0 Recovery Verification (4/4 Recovered)

Tested official `scorecard v5.7.0` locally (`GITHUB_AUTH_TOKEN` set) on four `LIVE_GITHUB_REPO_UNINDEXED` repositories that returned `HTTP 404` from `api.securityscorecards.dev`:

| Ecosystem | Repository (API 404) | Local CLI Score | Maintained | Vulnerabilities | Runtime |
| --- | --- | ---: | ---: | ---: | ---: |
| PyPI | `certifi/python-certifi` | 7.3 | 10 | 10 | 70.4s |
| PyPI | `pallets/werkzeug` | 6.0 | 10 | 0 | 85.7s |
| Go | `CycloneDX/cyclonedx-go` | 6.7 | 0 | 10 | 53.9s |
| npm | `ljharb/call-bind-apply-helpers` | 4.0 | 0 | 10 | 17.1s |

**Takeaway:** Local CLI reliably recovers scores for unindexed public GitHub repos (4/4 succeeded, exposing hidden risks such as `pallets/werkzeug` `Vulnerabilities=0` and `call-bind-apply-helpers` `4.0 / Maintained=0`), at a cost of ~17–86s per repo plus GitHub API token budget. However, 49% (`66/136`) of missing transitive entries stem from non-GitHub VCS paths (especially Go vanity domains like `golang.org/x/...`, `cel.dev/expr`) or missing registry metadata and therefore must still be tracked explicitly as coverage gaps.
