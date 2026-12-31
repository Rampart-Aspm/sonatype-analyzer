# Changelog

## [0.1.2]

With `analyzer.scope: namespace` the chart must be installed in the tenant's own namespace, and says so. Before, it let `analyzer.namespace` name another one, and Rampart refused the analyzer. The image is the same.

## [0.1.1]

Increased gRPC message size limit to 64 MiB to support large SBOM requests in a single Analyze call.

## [0.1.0]

First release. A Rampart external analyzer (gRPC) that looks up the components of an SBOM in Sonatype OSS Index, and the `ClusterExternalAnalyzer` (`analyzer.scope: cluster`, the default) or `ExternalAnalyzer` (`analyzer.scope: namespace`) that tells Rampart about it. It talks to Sonatype Guide with a personal access token (bearer), or to the original OSS Index with a user name and a token (basic). The token is read from a mounted Secret, never from a value.
