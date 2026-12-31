# Sonatype OSS Index analyzer for Rampart

A [Rampart](https://github.com/taha2samy-3/Rampart) **external analyzer**: a gRPC service that Rampart calls with the components of an SBOM and that
answers with the vulnerabilities [Sonatype OSS Index](https://ossindex.sonatype.org) (now served by Sonatype Guide) knows for them. This repository holds the
service, its image, and the Helm chart that installs it and tells Rampart about it, as a cluster-wide or a per-tenant resource.

It is an analyzer and not a feed because OSS Index is a service you ask about packages, not a database you download. Rampart's feeds bring bulk data keyed by CVE;
nothing can name the packages to fetch ahead of an SBOM. It speaks the contract in `api/analyzer/v1/analyzer.proto` (`Analyze`, `GetMetadata`, `HealthCheck`),
holds no vulnerability data, and keeps only a cache.

## How it behaves

It is **stateless and does nothing on its own**: no timer, no background loop, no call to Sonatype unless Rampart calls it. One `Analyze` call is the unit of work.
Within one call:

1. Each component with a **versioned package URL** (`pkg:npm/lodash@4.17.20`) of a **type that is asked about** is looked up. A component with no package URL or no version is counted as
   skipped (`components_skipped`), one of another type as unsupported (`components_unsupported`); neither is guessed at, and both are in the metrics so a caller can tell "nothing found" from "not looked at".
2. The package URL is sent **without its qualifiers and subpath** (`?type=jar`, `#path`). With them OSS Index answers "no vulnerabilities" (checked against the real service: log4j-core 2.14.1 has 7, the
   same with `?type=jar` has none), which would be a false all-clear. Dependency-Track does the same.
3. A package that several components share is asked about once, and each of those components gets its findings. An answer is matched to its package by a key that ignores case, percent-encoding, qualifiers
   and a `v` before the version, because Sonatype rewrites the coordinate it echoes (`gin@1.6.0` comes back as `gin@v1.6.0`, `@angular/core` as `%40angular/core`).
4. The packages go to `POST /api/v3/component-report` in batches of at most 128 (Sonatype refuses more), one request per batch.
5. A 429 or a 5xx is tried again (`OSSINDEX_RETRIES`, after the `Retry-After` it was given, else 0.5 s, 1 s, ...). A 401 is never tried again.
6. **All or nothing.** If a batch fails after its retries, the call fails with a gRPC error and returns **no findings**. A caller that closes findings that "were not reported again" must
   not do it after an error: the absence of an answer is not the absence of a vulnerability.
7. Answers are kept for `OSSINDEX_CACHE_TTL` (6 h), because Sonatype limits how often it is asked and the same packages come in SBOM after SBOM. A package that Sonatype said nothing about is not kept.
   Keep the TTL shorter than the interval at which the caller re-analyzes stored SBOMs, or a re-analysis reads its own cache and finds nothing new.

Whether the same SBOM is analyzed once or again later is the **caller's** decision (Rampart's), not this service's.

### How a vulnerability becomes a finding

| Sonatype field | Finding field | Rule |
|---|---|---|
| `cve`, else `id` | `vulnerability_id` | The CVE when there is one. Sonatype's own id is then added to the description. |
| `title`, else `displayName` | `title` | |
| `cvssScore`, `cvssVector` | `severity`, `cvss_score`, `cvss_vector` | Critical from 9.0, High from 7.0, Medium from 4.0, else Low, on the CVSS 3 scale; a CVSS 2 vector (no `CVSS:` prefix) has no Critical. No score is `UNKNOWN`. |
| `cwe` | `cwes` | Every number in it (`CWE-1321, CWE-20` gives two). `CWE-Other` has none. |
| `reference` | `source_advisory_url` | |
| `description` | `description` | |
| the component | `affected_component_ref` | The `ref` the caller sent. |

`fixed_version` and `recommendation` are left empty: OSS Index does not give them in a form that can be used without guessing.

### Errors the caller sees

| Sonatype | gRPC code |
|---|---|
| 401 | `Unauthenticated` (and `HealthCheck` says `NOT_SERVING` until a call succeeds) |
| 403 | `PermissionDenied` |
| 429 (after the retries) | `ResourceExhausted`, with the wait Sonatype asked for |
| 5xx, or Sonatype cannot be reached | `Unavailable` |
| the caller's deadline or cancel | `DeadlineExceeded`, `Canceled` |

## Configuration

All from the environment. The token is read **from a file** (a Secret mounted by the chart), never from a variable or an argument.

| Variable | Default | |
|---|---|---|
| `OSSINDEX_TOKEN_FILE` | | **Required.** The file holding the token. |
| `OSSINDEX_AUTH` | `auto` | `auto`: a Sonatype Guide personal access token (`sonatype_pat_...`) is sent as a Bearer token, any other token with basic authentication (as Dependency-Track decides it). `bearer` or `basic` force it. |
| `OSSINDEX_USERNAME` | | The account's user name. Required when the token is sent with basic authentication. |
| `OSSINDEX_BASE_URL` | `https://api.guide.sonatype.com` | **https only**: the token goes with every request. `https://ossindex.sonatype.org` is the original service. |
| `OSSINDEX_REPORT_PATH` | `/api/v3/component-report` | |
| `OSSINDEX_CACHE_TTL` | `6h` | `0` turns the cache off. |
| `OSSINDEX_BATCH_SIZE` | `128` | 1 to 128. |
| `OSSINDEX_HTTP_TIMEOUT` | `30s` | One request to Sonatype. |
| `OSSINDEX_RETRIES` | `2` | |
| `ANALYZER_LISTEN` | `:50051` | |
| `ANALYZER_PURL_TYPES` | `cargo,cocoapods,composer,conan,conda,cran,gem,golang,maven,npm,nuget,pypi,rpm,swift` | The package types that are asked about, and what `GetMetadata` reports as supported. The default is Dependency-Track's list, not one enumerated against Sonatype. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | | Serve gRPC over TLS. |

A configuration with any mistake is refused at start, with every mistake listed.

## Install

```sh
kubectl -n tools create secret generic sonatype-token --from-literal=token=<your Sonatype token>

# a ClusterExternalAnalyzer, for every tenant
helm install sonatype charts/rampart-analyzer-sonatype-oss-index -n tools --set ossIndex.tokenSecret.name=sonatype-token

# an ExternalAnalyzer for one tenant: the chart and the token's Secret are in that tenant's namespace
helm install sonatype charts/rampart-analyzer-sonatype-oss-index -n acme --set ossIndex.tokenSecret.name=sonatype-token \
  --set analyzer.scope=namespace
```

With the original OSS Index: `--set ossIndex.auth=basic --set ossIndex.baseUrl=https://ossindex.sonatype.org --set ossIndex.username=<your user name>`.
`charts/rampart-analyzer-sonatype-oss-index/values.yaml` says what each value does. Build the image with `docker build -t sonatype-analyzer .`.

## Compared with Dependency-Track

Read from Dependency-Track's own source (`OssIndexAnalysisTask`) and documentation (the vulnerability-analysis architecture page and the recurring-tasks page), because Rampart is meant to
do what it does.

| | Dependency-Track | This analyzer |
|---|---|---|
| Request | `POST /api/v3/component-report`, `coordinates`, batch size from configuration | The same, batches of at most 128 |
| Package URL sent | Without qualifiers and subpath; rewrites `@v` to `@` to avoid an OSS Index bug | Without qualifiers and subpath. The `@v` rewrite is not needed: the service accepts the `v` (checked) |
| Types asked about | cargo, cocoapods, composer, conan, conda, cran, gem, golang, maven, npm, nuget, pypi, rpm, swift | The same list, configurable |
| Authentication | A `sonatype_pat_` token is Bearer, any other token basic with the user name | The same (`auto`), and forceable |
| Cache | Per component, skipped when current | Per package, 6 h, configurable |
| Retry | Exponential back-off, 5 attempts | 429 and 5xx, back-off or the `Retry-After`, 2 retries (configurable) |
| A batch that fails after the retries | Returns an empty list and goes on (its source file: "a non-200 response ... returns an empty list") | **Fails the call and returns nothing**, so a caller cannot read the silence as "fixed" |

What Dependency-Track does **around** the analyzer is the caller's job, and is what an analyzer is run by:

- **It is not a single call, and not a loop.** An analysis starts on a **BOM upload** (priority 50), on a **manual** request (75), and on a **schedule** (0). The scheduled one looks every 60 s for projects whose last
  analysis started longer ago than the maximum age (24 h by default), oldest first, at most 50 in flight; any trigger resets a project's clock. (Older versions had a daily portfolio task, first run after 6 h, and
  cleared the cache of external sources every 72 h.)
- **One call per project per analyzer per run**: the whole BOM goes to each analyzer, the analyzers run side by side, and "analysis of individual components is not supported".
- **Findings are reconciled per analyzer**: a new finding is attributed to the analyzer that reported it; when that analyzer stops reporting it, its attribution is removed; a finding is inactive when no analyzer
  still reports it; and the attributions of an analyzer that **failed** are kept, because "the absence of a result does not imply the absence of a vulnerability". Users are notified of new and retracted vulnerabilities and of an analyzer error.

## Tests

| Command | What it proves |
|---|---|
| `go test -race ./...` | 34 tests against a stand-in for Sonatype: batching, both authentication schemes, retries, caching, the mapping, every error code, the configuration, the contract over a real gRPC connection, and a request of more than 4 MiB (a whole SBOM in one call). |
| `scripts/check-chart.sh` | The chart lints, both scopes render a resource the CRDs accept (`testdata/crds` holds Rampart's two CRDs), the token is a mounted file, and seven configurations that cannot work are refused. |
| `SONATYPE_TOKEN_FILE=<file> go test -tags live -run TestLiveSonatype -v ./...` | The service itself against the real Sonatype, with your token. It spends a few requests of your quota and is never run by CI. |
| `scripts/check-contract.sh` | The vendored contract is Rampart's. |

## Checked against the real service (2026-11-19)

With a Sonatype Guide personal access token:

- `POST https://api.guide.sonatype.com/api/v3/component-report` with `Authorization: Bearer <token>` answers `200` in OSS Index's format; without a token it answers `401`.
- 129 coordinates in one request answer `400 "Request for more than 128 components"`: the limit is real.
- `lodash@4.17.20` returns 5 vulnerabilities, including `CVE-2021-23337` (High, CVSS 7.2, CWE 94). `log4j-core@2.14.1` written with `?type=jar` is found as Log4Shell, `CVE-2021-44228` (Critical, 10.0), because the qualifier is
  removed; sent as it was, the service answers none. `gin@1.6.0` and an unencoded `@angular/core@12.0.0` are matched to their answers. A `deb` package answered no vulnerabilities and no error.
- The live test (`go test -tags live`) checks all of that in one request: 6 components, 4 packages asked about, 22 vulnerabilities.
- The original `https://ossindex.sonatype.org` answered `401` to a made-up token. Basic authentication with a real account was **not** tried.
- No rate-limit header was seen, so the limits are not known.

## Not verified, and not built

- **Terms of use.** The OSS Index terms of service could not be read, so whether it may be used inside a commercial product, and at what volume, is not checked. Each installation uses its own token.
- **Which package types Sonatype supports** was not enumerated: the default list is Dependency-Track's. `deb` was the only other type tried.
- **Basic authentication** with a real OSS Index account.
- **What Rampart does with the resource** (verified in Rampart's own tests, not against this service): its operator reads the resource, the Analyzers tab lists it and can **Test** it (health and metadata, no
  component sent), and an analysis sends it the whole SBOM in one call on upload, on request and on a schedule. A tenant's `ExternalAnalyzer` can name only a `service`. The resource is **refused with a reason** if it
  asks for `protocol: http`, `tls.caSecretRef` or `auth.secretRef` (Rampart cannot honour them). Rampart dials plain gRPC unless the resource says `tls.insecure: false`, and then checks this service's certificate against the
  system roots; this service serves TLS only when `TLS_CERT_FILE` and `TLS_KEY_FILE` are set, so without them keep it inside the cluster (`networkPolicy`). **Not yet run end to end:** this image called by a running Rampart
  against a cluster. The pieces are each tested (Rampart's client against a gRPC analyzer, this service over real gRPC with a 5 MiB request, the chart's output against Rampart's CRDs), the whole is not.

## The contract

`api/analyzer/v1/` is a copy of Rampart's analyzer contract (`pkg/api/analyzer/v1/analyzer.proto` in the Rampart repository, which owns it) and of the Go code generated from it, copied as it is. Only the
`go_package` line of the `.proto` names this module; the descriptor inside the generated code still names Rampart's path, which does no harm while the two are never linked into one program. When Rampart changes the
contract, copy the `.proto` again and regenerate the Go code with `protoc`; `scripts/check-contract.sh` tells you when the `.proto` has drifted.

## Releasing

| Tag | Publishes |
|---|---|
| `vX.Y.Z` | The image `ghcr.io/<owner>/analyzers/sonatype-oss-index:X.Y.Z`, for amd64 and arm64, signed and with provenance (`.github/workflows/release-image.yml`). |
| `chart-vX.Y.Z` | The chart to `oci://ghcr.io/<owner>/charts`, signed, with a GitHub release (`.github/workflows/release-chart.yml`). `Chart.yaml`'s `version` and a `## [X.Y.Z]` section of the chart's `CHANGELOG.md` must match the tag. |

The chart installs the image tagged with its `appVersion`: change it with the release of the image.
