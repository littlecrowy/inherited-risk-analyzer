# Inherited Supply Chain Risk Report: `C:\Users\klein\.gemini\antigravity\scratch\inherited-risk-analyzer\scan_targets\scorecard`

## Direct vs. Transitive (Inherited) Summary

| Tier | Components | Scorecard Coverage | Mean Scorecard | Min Scorecard | OSV Coverage | Known OSV Vulns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct (depth = 1) | 44 | 25/44 | 5.95 | 2.3 | 44/44 | 0 |
| Transitive (depth >= 2) | 184 | 108/184 | 4.94 | 1.8 | 184/184 | 1 |

- **Inherited Risk Gap (Direct Mean - Transitive Min):** `4.15`

## Component Breakdown

| Component | Version | Tier | Depth | GitHub Repo | Scorecard | OSV Vulns |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `actionlint.kjanat.dev` | `v1.17.1` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `bitbucket.org/creachadair/stringset` | `v0.0.14` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cel.dev/expr` | `v0.25.3` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/auth/oauth2adapt` | `v0.3.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/auth` | `v0.24.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/compute/metadata` | `v0.10.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/iam` | `v1.13.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/monitoring` | `v1.30.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go/storage` | `v1.70.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `cloud.google.com/go` | `v0.123.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `dario.cat/mergo` | `v1.0.2` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/api/v3` | `v3.0.0-20260811035547-133c155ce203` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/api/v3alpha` | `v0.0.0-20260811035547-133c155ce203` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/util/maven` | `v0.0.0-20260928000106-0e158e8db197` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/util/pypi` | `v0.0.0-20260727054525-2946ae4a6141` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/util/resolve` | `v0.0.0-20260727054525-2946ae4a6141` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `deps.dev/util/semver` | `v0.0.0-20260727054525-2946ae4a6141` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `github.com/aead/serpent` | `v0.0.0-20160714141033-fba169763ea6` | TRANSITIVE | 2 | `aead/serpent` | 2.0 | 0 |
| `github.com/agext/levenshtein` | `v1.2.3` | TRANSITIVE | 2 | `agext/levenshtein` | 1.8 | 0 |
| `github.com/anchore/go-lzo` | `v0.1.0` | TRANSITIVE | 2 | `anchore/go-lzo` | N/A (HTTP 404) | 0 |
| `github.com/anchore/go-struct-converter` | `v0.1.0` | TRANSITIVE | 2 | `anchore/go-struct-converter` | 7.8 | 0 |
| `github.com/ayoubfaouzi/pkcs7` | `v0.2.3` | TRANSITIVE | 2 | `ayoubfaouzi/pkcs7` | N/A (HTTP 404) | 0 |
| `github.com/bazelbuild/buildtools` | `v0.0.0-20260716142318-04cf7de1434f` | TRANSITIVE | 2 | `bazelbuild/buildtools` | 6.7 | 0 |
| `github.com/bmatcuk/doublestar/v4` | `v4.10.0` | TRANSITIVE | 2 | `bmatcuk/doublestar` | 4.0 | 0 |
| `github.com/bombsimon/logrusr/v2` | `v2.0.1` | DIRECT | 1 | `bombsimon/logrusr` | 2.8 | 0 |
| `github.com/bradleyfalzon/ghinstallation/v2` | `v2.19.0` | DIRECT | 1 | `bradleyfalzon/ghinstallation` | 5.5 | 0 |
| `github.com/BurntSushi/toml` | `v1.6.0` | TRANSITIVE | 2 | `BurntSushi/toml` | 3.8 | 0 |
| `github.com/caarlos0/env/v6` | `v6.10.1` | DIRECT | 1 | `caarlos0/env` | 6.7 | 0 |
| `github.com/canonical/chisel-manifest` | `v1.2.0` | TRANSITIVE | 2 | `canonical/chisel-manifest` | N/A (HTTP 404) | 0 |
| `github.com/cespare/xxhash/v2` | `v2.3.0` | TRANSITIVE | 2 | `cespare/xxhash` | 3.0 | 0 |
| `github.com/clipperhouse/uax29/v2` | `v2.7.0` | TRANSITIVE | 2 | `clipperhouse/uax29` | 3.7 | 0 |
| `github.com/cloudflare/circl` | `v1.6.4` | TRANSITIVE | 2 | `cloudflare/circl` | 7.4 | 0 |
| `github.com/cncf/xds/go` | `v0.0.0-20260202195803-dba9d589def2` | TRANSITIVE | 2 | `cncf/xds` | 4.1 | 0 |
| `github.com/common-nighthawk/go-figure` | `v0.0.0-20210622060536-734e95fb86be` | TRANSITIVE | 2 | `common-nighthawk/go-figure` | 2.1 | 0 |
| `github.com/compose-spec/compose-go/v2` | `v2.14.0` | TRANSITIVE | 2 | `compose-spec/compose-go` | 5.8 | 0 |
| `github.com/containerd/errdefs/pkg` | `v0.3.0` | TRANSITIVE | 2 | `containerd/errdefs` | 6.1 | 0 |
| `github.com/containerd/errdefs` | `v1.0.0` | TRANSITIVE | 2 | `containerd/errdefs` | 6.1 | 0 |
| `github.com/containerd/typeurl/v2` | `v2.3.0` | TRANSITIVE | 2 | `containerd/typeurl` | 6.5 | 0 |
| `github.com/CycloneDX/cyclonedx-go` | `v0.12.0` | TRANSITIVE | 2 | `CycloneDX/cyclonedx-go` | N/A (HTTP 404) | 0 |
| `github.com/cyphar/filepath-securejoin` | `v0.7.0` | TRANSITIVE | 2 | `cyphar/filepath-securejoin` | 3.0 | 0 |
| `github.com/davecgh/go-spew` | `v1.1.2-0.20180830191138-d8f796af33cc` | TRANSITIVE | 2 | `davecgh/go-spew` | 2.9 | 0 |
| `github.com/deitch/magic` | `v0.0.0-20240306090643-c67ab88f10cb` | TRANSITIVE | 2 | `deitch/magic` | N/A (HTTP 404) | 0 |
| `github.com/diskfs/go-diskfs` | `v1.7.0` | TRANSITIVE | 2 | `diskfs/go-diskfs` | 5.3 | 0 |
| `github.com/distribution/reference` | `v0.6.0` | TRANSITIVE | 2 | `distribution/reference` | N/A (HTTP 404) | 0 |
| `github.com/djherbis/times` | `v1.6.0` | TRANSITIVE | 2 | `djherbis/times` | 2.8 | 0 |
| `github.com/docker/cli` | `v29.9.3+incompatible` | TRANSITIVE | 2 | `docker/cli` | 8.2 | 0 |
| `github.com/docker/docker-credential-helpers` | `v0.9.9` | TRANSITIVE | 2 | `docker/docker-credential-helpers` | 7.4 | 0 |
| `github.com/docker/go-connections` | `v0.8.1` | TRANSITIVE | 2 | `docker/go-connections` | 8.2 | 0 |
| `github.com/docker/go-units` | `v0.5.0` | TRANSITIVE | 2 | `docker/go-units` | 6.9 | 0 |
| `github.com/dsoprea/go-exfat` | `v0.0.0-20190906070738-5e932fbdb589` | TRANSITIVE | 2 | `dsoprea/go-exfat` | N/A (HTTP 404) | 0 |
| `github.com/dsoprea/go-logging` | `v0.0.0-20200710184922-b02d349568dd` | TRANSITIVE | 2 | `dsoprea/go-logging` | 2.0 | 0 |
| `github.com/dustin/go-humanize` | `v1.0.1` | TRANSITIVE | 2 | `dustin/go-humanize` | 7.2 | 0 |
| `github.com/edsrzf/mmap-go` | `v1.2.0` | TRANSITIVE | 2 | `edsrzf/mmap-go` | 3.3 | 0 |
| `github.com/elliotwutingfeng/asciiset` | `v0.0.0-20260801111138-45c5fff54b41` | TRANSITIVE | 2 | `elliotwutingfeng/asciiset` | N/A (HTTP 404) | 0 |
| `github.com/emirpasic/gods` | `v1.18.1` | TRANSITIVE | 2 | `emirpasic/gods` | 4.4 | 0 |
| `github.com/envoyproxy/go-control-plane/envoy` | `v1.39.1-0.20260819172001-e6e3fd93e4be` | TRANSITIVE | 2 | `envoyproxy/go-control-plane` | N/A (HTTP 404) | 0 |
| `github.com/envoyproxy/protoc-gen-validate` | `v1.3.3` | TRANSITIVE | 2 | `envoyproxy/protoc-gen-validate` | 5.2 | 0 |
| `github.com/erikvarga/go-rpmdb` | `v0.0.0-20261001143808-1a11b79cbdd3` | TRANSITIVE | 2 | `erikvarga/go-rpmdb` | N/A (HTTP 404) | 0 |
| `github.com/fatih/color` | `v1.19.0` | TRANSITIVE | 2 | `fatih/color` | 4.6 | 0 |
| `github.com/felixge/httpsnoop` | `v1.1.0` | TRANSITIVE | 2 | `felixge/httpsnoop` | 3.6 | 0 |
| `github.com/GehirnInc/crypt` | `v0.0.0-20230320061759-8cc1b52080c5` | TRANSITIVE | 2 | `GehirnInc/crypt` | 3.3 | 0 |
| `github.com/go-errors/errors` | `v1.5.1` | TRANSITIVE | 2 | `go-errors/errors` | 2.6 | 0 |
| `github.com/go-git/gcfg` | `v1.5.1-0.20230307220236-3a3c6141e376` | TRANSITIVE | 2 | `go-git/gcfg` | 8.3 | 0 |
| `github.com/go-git/go-billy/v5` | `v5.9.2` | DIRECT | 1 | `go-git/go-billy` | 9.0 | 0 |
| `github.com/go-git/go-git/v5` | `v5.19.3` | DIRECT | 1 | `go-git/go-git` | 9.3 | 0 |
| `github.com/go-jose/go-jose/v4` | `v4.1.6` | TRANSITIVE | 2 | `go-jose/go-jose` | 6.6 | 0 |
| `github.com/go-logr/logr` | `v1.4.4` | DIRECT | 1 | `go-logr/logr` | N/A (HTTP 404) | 0 |
| `github.com/go-logr/stdr` | `v1.2.2` | TRANSITIVE | 2 | `go-logr/stdr` | 3.3 | 0 |
| `github.com/go-ole/go-ole` | `v1.3.0` | TRANSITIVE | 2 | `go-ole/go-ole` | 5.4 | 0 |
| `github.com/go-restruct/restruct` | `v1.2.0-alpha` | TRANSITIVE | 2 | `go-restruct/restruct` | 3.4 | 0 |
| `github.com/go-task/slim-sprig/v3` | `v3.0.0` | TRANSITIVE | 2 | `go-task/slim-sprig` | 3.4 | 0 |
| `github.com/go-viper/mapstructure/v2` | `v2.5.0` | TRANSITIVE | 2 | `go-viper/mapstructure` | 6.5 | 0 |
| `github.com/gobwas/glob` | `v0.2.3` | TRANSITIVE | 2 | `gobwas/glob` | 4.5 | 0 |
| `github.com/golang-jwt/jwt/v4` | `v4.5.2` | TRANSITIVE | 2 | `golang-jwt/jwt` | 8.1 | 0 |
| `github.com/golang/groupcache` | `v0.0.0-20241129210726-2c02b8208cf8` | TRANSITIVE | 2 | `golang/groupcache` | 3.8 | 0 |
| `github.com/google/go-cmp` | `v0.7.0` | DIRECT | 1 | `google/go-cmp` | 8.3 | 0 |
| `github.com/google/go-containerregistry` | `v0.22.1` | DIRECT | 1 | `google/go-containerregistry` | 8.5 | 0 |
| `github.com/google/go-github/v82` | `v82.0.0` | DIRECT | 1 | `google/go-github` | 8.5 | 0 |
| `github.com/google/go-github/v88` | `v88.0.0` | TRANSITIVE | 2 | `google/go-github` | 8.5 | 0 |
| `github.com/google/go-querystring` | `v1.2.0` | TRANSITIVE | 2 | `google/go-querystring` | 4.6 | 0 |
| `github.com/google/jsonschema-go` | `v0.4.3` | DIRECT | 1 | `google/jsonschema-go` | N/A (HTTP 404) | 0 |
| `github.com/google/osv-scalibr` | `v0.5.4-0.20261105012210-c80efcc25cd9` | DIRECT | 1 | `google/osv-scalibr` | N/A (HTTP 404) | 0 |
| `github.com/google/osv-scanner/v2` | `v2.7.1` | DIRECT | 1 | `google/osv-scanner` | 8.6 | 0 |
| `github.com/google/pprof` | `v0.0.0-20260802141513-ef3492d7dac3` | TRANSITIVE | 2 | `google/pprof` | 8.5 | 0 |
| `github.com/google/s2a-go` | `v0.1.11` | TRANSITIVE | 2 | `google/s2a-go` | 5.8 | 0 |
| `github.com/google/uuid` | `v1.6.0` | DIRECT | 1 | `google/uuid` | 6.9 | 0 |
| `github.com/google/wire` | `v0.7.0` | TRANSITIVE | 2 | `google/wire` | 4.5 | 0 |
| `github.com/googleapis/enterprise-certificate-proxy` | `v0.3.23` | TRANSITIVE | 2 | `googleapis/enterprise-certificate-proxy` | 7.1 | 0 |
| `github.com/googleapis/gax-go/v2` | `v2.26.2` | TRANSITIVE | 2 | `googleapis/gax-go` | 8.2 | 0 |
| `github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp` | `v1.37.0` | TRANSITIVE | 2 | `GoogleCloudPlatform/opentelemetry-operations-go` | 8.5 | 0 |
| `github.com/GoogleCloudPlatform/opentelemetry-operations-go/exporter/metric` | `v0.61.0` | TRANSITIVE | 2 | `GoogleCloudPlatform/opentelemetry-operations-go` | 8.5 | 0 |
| `github.com/GoogleCloudPlatform/opentelemetry-operations-go/internal/resourcemapping` | `v0.61.0` | TRANSITIVE | 2 | `GoogleCloudPlatform/opentelemetry-operations-go` | 8.5 | 0 |
| `github.com/h2non/filetype` | `v1.1.3` | DIRECT | 1 | `h2non/filetype` | 3.5 | 0 |
| `github.com/hashicorp/go-cleanhttp` | `v0.5.2` | DIRECT | 1 | `hashicorp/go-cleanhttp` | 6.1 | 0 |
| `github.com/hashicorp/go-retryablehttp` | `v0.7.8` | TRANSITIVE | 2 | `hashicorp/go-retryablehttp` | 5.7 | 0 |
| `github.com/hmarr/codeowners` | `v1.2.1` | DIRECT | 1 | `hmarr/codeowners` | 3.0 | 0 |
| `github.com/ianlancetaylor/demangle` | `v0.0.0-20261012173340-cbb8aaea4290` | TRANSITIVE | 2 | `ianlancetaylor/demangle` | 4.8 | 0 |
| `github.com/icholy/digest` | `v1.2.0` | TRANSITIVE | 2 | `icholy/digest` | 2.9 | 0 |
| `github.com/in-toto/attestation` | `v1.2.0` | DIRECT | 1 | `in-toto/attestation` | N/A (HTTP 404) | 0 |
| `github.com/inconshreveable/mousetrap` | `v1.1.0` | TRANSITIVE | 2 | `inconshreveable/mousetrap` | 2.1 | 0 |
| `github.com/jbenet/go-context` | `v0.0.0-20150711004518-d14ea06fba99` | TRANSITIVE | 2 | `jbenet/go-context` | 2.0 | 0 |
| `github.com/jedib0t/go-pretty/v6` | `v6.8.3` | TRANSITIVE | 2 | `jedib0t/go-pretty` | 6.7 | 0 |
| `github.com/kevinburke/ssh_config` | `v1.6.0` | TRANSITIVE | 2 | `kevinburke/ssh_config` | 6.9 | 0 |
| `github.com/klauspost/compress` | `v1.20.2` | TRANSITIVE | 2 | `klauspost/compress` | 7.7 | 0 |
| `github.com/lunixbochs/struc` | `v0.0.0-20241101090106-8d528fa2c543` | TRANSITIVE | 2 | `lunixbochs/struc` | 2.5 | 0 |
| `github.com/masahiro331/go-ext4-filesystem` | `v0.0.0-20260423010602-fe51f5b5e52b` | TRANSITIVE | 2 | `masahiro331/go-ext4-filesystem` | 3.6 | 0 |
| `github.com/Masterminds/semver/v3` | `v3.4.0` | TRANSITIVE | 2 | `Masterminds/semver` | 5.5 | 0 |
| `github.com/mattn/go-colorable` | `v0.1.15` | TRANSITIVE | 2 | `mattn/go-colorable` | 4.5 | 0 |
| `github.com/mattn/go-isatty` | `v0.0.24` | TRANSITIVE | 2 | `mattn/go-isatty` | 3.2 | 0 |
| `github.com/mattn/go-runewidth` | `v0.0.28` | TRANSITIVE | 2 | `mattn/go-runewidth` | 4.8 | 0 |
| `github.com/mattn/go-shellwords` | `v1.0.14` | TRANSITIVE | 2 | `mattn/go-shellwords` | 4.3 | 0 |
| `github.com/micromdm/plist` | `v0.2.2` | TRANSITIVE | 2 | `micromdm/plist` | N/A (HTTP 404) | 0 |
| `github.com/microsoft/azure-devops-go-api/azuredevops/v7` | `v7.1.0` | DIRECT | 1 | `microsoft/azure-devops-go-api` | 4.7 | 0 |
| `github.com/Microsoft/go-winio` | `v0.6.4` | TRANSITIVE | 2 | `Microsoft/go-winio` | 8.7 | 0 |
| `github.com/moby/buildkit` | `v0.35.0` | DIRECT | 1 | `moby/buildkit` | 8.6 | 0 |
| `github.com/moby/docker-image-spec` | `v1.3.1` | TRANSITIVE | 2 | `moby/docker-image-spec` | 2.5 | 0 |
| `github.com/moby/moby/api` | `v1.55.0` | TRANSITIVE | 2 | `moby/moby` | 9.1 | 0 |
| `github.com/moby/moby/client` | `v0.5.1` | TRANSITIVE | 2 | `moby/moby` | 9.1 | 0 |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | DIRECT | 1 | `modelcontextprotocol/go-sdk` | 9.4 | 0 |
| `github.com/ncruces/go-strftime` | `v1.0.0` | TRANSITIVE | 2 | `ncruces/go-strftime` | 3.6 | 0 |
| `github.com/olekukonko/errors` | `v1.1.0` | TRANSITIVE | 2 | `olekukonko/errors` | N/A (HTTP 404) | 0 |
| `github.com/olekukonko/ll` | `v0.0.9` | TRANSITIVE | 2 | `olekukonko/ll` | N/A (HTTP 404) | 0 |
| `github.com/olekukonko/tablewriter` | `v1.0.9` | DIRECT | 1 | `olekukonko/tablewriter` | 4.4 | 0 |
| `github.com/onsi/ginkgo/v2` | `v2.34.0` | DIRECT | 1 | `onsi/ginkgo` | 5.7 | 0 |
| `github.com/onsi/gomega` | `v1.44.0` | DIRECT | 1 | `onsi/gomega` | 4.5 | 0 |
| `github.com/opencontainers/go-digest` | `v1.0.0` | TRANSITIVE | 2 | `opencontainers/go-digest` | 6.5 | 0 |
| `github.com/opencontainers/image-spec` | `v1.1.1` | TRANSITIVE | 2 | `opencontainers/image-spec` | 6.0 | 0 |
| `github.com/ossf/osv-schema/bindings/go` | `v0.0.0-20261026052736-6410c13304f9` | DIRECT | 1 | `ossf/osv-schema` | N/A (HTTP 404) | 0 |
| `github.com/otiai10/copy` | `v1.14.1` | DIRECT | 1 | `otiai10/copy` | 5.6 | 0 |
| `github.com/otiai10/mint` | `v1.6.3` | TRANSITIVE | 2 | `otiai10/mint` | 3.1 | 0 |
| `github.com/owenrumney/go-sarif/v3` | `v3.3.2` | TRANSITIVE | 2 | `owenrumney/go-sarif` | 4.8 | 0 |
| `github.com/package-url/packageurl-go` | `v0.1.7` | TRANSITIVE | 2 | `package-url/packageurl-go` | N/A (HTTP 404) | 0 |
| `github.com/pandatix/go-cvss` | `v0.6.4` | TRANSITIVE | 2 | `pandatix/go-cvss` | 8.6 | 0 |
| `github.com/pierrec/lz4/v4` | `v4.1.27` | TRANSITIVE | 2 | `pierrec/lz4` | 5.2 | 0 |
| `github.com/pjbgf/sha1cd` | `v0.7.0` | TRANSITIVE | 2 | `pjbgf/sha1cd` | 7.3 | 0 |
| `github.com/pkg/errors` | `v0.9.1` | TRANSITIVE | 2 | `pkg/errors` | 3.3 | 0 |
| `github.com/pkg/xattr` | `v0.4.12` | TRANSITIVE | 2 | `pkg/xattr` | N/A (HTTP 404) | 0 |
| `github.com/planetscale/vtprotobuf` | `v0.6.1-0.20240319094008-0393e58bdf10` | TRANSITIVE | 2 | `planetscale/vtprotobuf` | 5.5 | 0 |
| `github.com/ProtonMail/go-crypto` | `v1.4.1` | TRANSITIVE | 2 | `ProtonMail/go-crypto` | N/A (HTTP 404) | 0 |
| `github.com/remyoudompheng/bigfft` | `v0.0.0-20230129092748-24d4a6f8daec` | TRANSITIVE | 2 | `remyoudompheng/bigfft` | 2.9 | 0 |
| `github.com/rivo/uniseg` | `v0.4.7` | TRANSITIVE | 2 | `rivo/uniseg` | 4.8 | 0 |
| `github.com/robfig/cron/v3` | `v3.0.1` | TRANSITIVE | 2 | `robfig/cron` | 2.5 | 0 |
| `github.com/rust-secure-code/go-rustaudit` | `v0.0.0-20250226111315-e20ec32e963c` | TRANSITIVE | 2 | `rust-secure-code/go-rustaudit` | N/A (HTTP 404) | 0 |
| `github.com/saferwall/pe` | `v1.6.5` | TRANSITIVE | 2 | `saferwall/pe` | 2.3 | 0 |
| `github.com/santhosh-tekuri/jsonschema/v6` | `v6.0.3` | TRANSITIVE | 2 | `santhosh-tekuri/jsonschema` | 3.6 | 0 |
| `github.com/segmentio/asm` | `v1.2.1` | TRANSITIVE | 2 | `segmentio/asm` | 4.9 | 0 |
| `github.com/segmentio/encoding` | `v0.5.4` | TRANSITIVE | 2 | `segmentio/encoding` | 4.2 | 0 |
| `github.com/sergi/go-diff` | `v1.4.0` | TRANSITIVE | 2 | `sergi/go-diff` | 4.6 | 0 |
| `github.com/shirou/gopsutil` | `v3.21.11+incompatible` | TRANSITIVE | 2 | `shirou/gopsutil` | 7.5 | 0 |
| `github.com/shurcooL/githubv4` | `v0.0.0-20201206200315-234843c633fa` | DIRECT | 1 | `shurcooL/githubv4` | 2.9 | 0 |
| `github.com/shurcooL/graphql` | `v0.0.0-20200928012149-18c5c3165e3a` | DIRECT | 1 | `shurcooL/graphql` | 2.3 | 0 |
| `github.com/sirupsen/logrus` | `v1.10.2` | DIRECT | 1 | `sirupsen/logrus` | 5.6 | 0 |
| `github.com/skeema/knownhosts` | `v1.3.2` | TRANSITIVE | 2 | `skeema/knownhosts` | 3.1 | 0 |
| `github.com/spdx/gordf` | `v0.0.0-20250128162952-000978ccd6fb` | TRANSITIVE | 2 | `spdx/gordf` | 2.9 | 0 |
| `github.com/spdx/tools-golang` | `v0.5.7` | TRANSITIVE | 2 | `spdx/tools-golang` | 6.0 | 0 |
| `github.com/spf13/cobra` | `v1.10.2` | DIRECT | 1 | `spf13/cobra` | 5.4 | 0 |
| `github.com/spf13/pflag` | `v1.0.10` | TRANSITIVE | 2 | `spf13/pflag` | 6.3 | 0 |
| `github.com/spiffe/go-spiffe/v2` | `v2.8.1` | TRANSITIVE | 2 | `spiffe/go-spiffe` | 6.4 | 0 |
| `github.com/tidwall/gjson` | `v1.20.0` | TRANSITIVE | 2 | `tidwall/gjson` | 3.9 | 0 |
| `github.com/tidwall/jsonc` | `v0.3.3` | TRANSITIVE | 2 | `tidwall/jsonc` | 2.3 | 0 |
| `github.com/tidwall/match` | `v1.2.0` | TRANSITIVE | 2 | `tidwall/match` | 2.9 | 0 |
| `github.com/tidwall/pretty` | `v1.2.2` | TRANSITIVE | 2 | `tidwall/pretty` | 3.4 | 0 |
| `github.com/tink-crypto/tink-go/v2` | `v2.7.0` | TRANSITIVE | 2 | `tink-crypto/tink-go` | N/A (HTTP 404) | 0 |
| `github.com/tklauser/go-sysconf` | `v0.4.0` | TRANSITIVE | 2 | `tklauser/go-sysconf` | 4.8 | 0 |
| `github.com/tklauser/numcpus` | `v0.12.0` | TRANSITIVE | 2 | `tklauser/numcpus` | 4.8 | 0 |
| `github.com/tonistiigi/go-csvvalue` | `v0.0.0-20240814133006-030d3b2625d0` | TRANSITIVE | 2 | `tonistiigi/go-csvvalue` | N/A (HTTP 404) | 0 |
| `github.com/ulikunitz/xz` | `v0.5.16` | TRANSITIVE | 2 | `ulikunitz/xz` | 5.9 | 0 |
| `github.com/Velocidex/json` | `v0.0.0-20220224052537-92f3c0326e5a` | TRANSITIVE | 2 | `Velocidex/json` | N/A (HTTP 404) | 0 |
| `github.com/Velocidex/ordereddict` | `v0.0.0-20250821063524-02dc06e46238` | TRANSITIVE | 2 | `Velocidex/ordereddict` | N/A (HTTP 404) | 0 |
| `github.com/Velocidex/yaml/v2` | `v2.2.8` | TRANSITIVE | 2 | `Velocidex/yaml` | N/A (HTTP 404) | 0 |
| `github.com/xanzy/ssh-agent` | `v0.3.3` | TRANSITIVE | 2 | `xanzy/ssh-agent` | 2.6 | 0 |
| `github.com/xeipuuv/gojsonpointer` | `v0.0.0-20190905194746-02993c407bfb` | TRANSITIVE | 2 | `xeipuuv/gojsonpointer` | 2.6 | 0 |
| `github.com/xeipuuv/gojsonreference` | `v0.0.0-20180127040603-bd5ef7bd5415` | TRANSITIVE | 2 | `xeipuuv/gojsonreference` | 2.1 | 0 |
| `github.com/xeipuuv/gojsonschema` | `v1.2.0` | DIRECT | 1 | `xeipuuv/gojsonschema` | 2.9 | 0 |
| `github.com/xhit/go-str2duration/v2` | `v2.1.0` | TRANSITIVE | 2 | `xhit/go-str2duration` | 2.7 | 0 |
| `github.com/yosida95/uritemplate/v3` | `v3.0.2` | TRANSITIVE | 2 | `yosida95/uritemplate` | 2.6 | 0 |
| `github.com/yusufpapurcu/wmi` | `v1.2.4` | TRANSITIVE | 2 | `yusufpapurcu/wmi` | 2.1 | 0 |
| `gitlab.com/gitlab-org/api/client-go` | `v1.46.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `go.etcd.io/bbolt` | `v1.5.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opencensus.io` | `v0.24.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/auto/sdk` | `v1.2.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/contrib/detectors/gcp` | `v1.46.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc` | `v0.72.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp` | `v0.72.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel/log` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel/metric` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel/sdk/metric` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel/sdk` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel/trace` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.opentelemetry.io/otel` | `v1.47.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.uber.org/mock` | `v0.6.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `go.uber.org/multierr` | `v1.11.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.uber.org/zap` | `v1.28.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `go.yaml.in/yaml/v2` | `v2.4.4` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `go.yaml.in/yaml/v3` | `v3.0.6` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `go.yaml.in/yaml/v4` | `v4.0.0-rc.7` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `gocloud.dev` | `v0.47.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `golang.org/x/crypto` | `v0.58.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 1 |
| `golang.org/x/mod` | `v0.42.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/net` | `v0.62.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/oauth2` | `v0.38.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `golang.org/x/sync` | `v0.25.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `golang.org/x/sys` | `v0.50.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/telemetry` | `v0.0.0-20261009151841-97e8ea77aa2a` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/text` | `v0.44.0` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `golang.org/x/time` | `v0.16.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/tools` | `v0.52.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/vuln` | `v1.6.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `golang.org/x/xerrors` | `v0.0.0-20240903120638-7835f813f4da` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/api` | `v0.307.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/genproto/googleapis/api` | `v0.0.0-20261012220534-4341edf3f941` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/genproto/googleapis/rpc` | `v0.0.0-20261019180522-ce908d29299b` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/genproto` | `v0.0.0-20260904194346-d0f1323225a4` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/grpc` | `v1.85.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `google.golang.org/protobuf` | `v1.36.12` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `gopkg.in/ini.v1` | `v1.67.3` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `gopkg.in/warnings.v0` | `v0.1.2` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `gopkg.in/yaml.v3` | `v3.0.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `modernc.org/libc` | `v1.74.4` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `modernc.org/mathutil` | `v1.7.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `modernc.org/memory` | `v1.11.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `modernc.org/sqlite` | `v1.56.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `mvdan.cc/sh/v3` | `v3.14.1` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `osv.dev/bindings/go` | `v0.0.0-20261007022941-648e046ef8ee` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `sigs.k8s.io/release-utils` | `v0.11.1` | DIRECT | 1 | `-` | N/A (no repo) | 0 |
| `sigs.k8s.io/yaml` | `v1.6.0` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `www.velocidex.com/golang/go-ntfs` | `v0.2.1` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
| `www.velocidex.com/golang/regparser` | `v0.0.0-20250203141505-31e704a67ef7` | TRANSITIVE | 2 | `-` | N/A (no repo) | 0 |
