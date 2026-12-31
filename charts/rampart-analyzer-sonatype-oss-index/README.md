# rampart-analyzer-sonatype-oss-index

Installs the [Sonatype OSS Index analyzer](https://github.com/Rampart-Aspm/sonatype-analyzer) for Rampart: a Deployment and a Service, and the resource that tells
Rampart about it, a `ClusterExternalAnalyzer` (for every tenant) or an `ExternalAnalyzer` (for one tenant's namespace).

```sh
kubectl -n tools create secret generic sonatype-token --from-literal=token=<your Sonatype token>
helm install sonatype oci://ghcr.io/rampart-aspm/charts/rampart-analyzer-sonatype-oss-index --version 0.1.0 -n tools --set ossIndex.tokenSecret.name=sonatype-token
```

`values.yaml` says what each value does. The ones that matter:

| Value | Default | |
|---|---|---|
| `ossIndex.tokenSecret.name`, `.key` | `""`, `token` | **Required.** The Secret that holds the token. It never goes through values. |
| `ossIndex.baseUrl` | `https://api.guide.sonatype.com` | https only. `https://ossindex.sonatype.org` is the original service. |
| `ossIndex.auth` | `auto` | `auto` sends a `sonatype_pat_...` token as Bearer and any other token with basic authentication; `bearer` or `basic` force it. Basic needs `ossIndex.username`. |
| `ossIndex.purlTypes` | `[]` | The package types asked about. Empty is Dependency-Track's list (cargo, cocoapods, composer, conan, conda, cran, gem, golang, maven, npm, nuget, pypi, rpm, swift). |
| `analyzer.scope` | `cluster` | `cluster` creates a `ClusterExternalAnalyzer`; `namespace` creates an `ExternalAnalyzer` for one tenant: install the chart in that tenant's namespace, because Rampart lets it name only a Service there. |
| `analyzer.enabled` | `true` | `false` creates no resource. |
| `networkPolicy.enabled` | `false` | With it on, `networkPolicy.ingressFrom` (who may call the analyzer) is required. |
| `tls.secretName` | `""` | Serve gRPC over TLS. Rampart's client does not use TLS yet, so keep the Service inside the cluster. |

The chart refuses a configuration that cannot work when it is rendered: no token Secret, basic without a user name, scope `namespace` without a namespace, an
unknown scope, an `http` base URL, a batch over 128, a network policy with nobody allowed to call.
