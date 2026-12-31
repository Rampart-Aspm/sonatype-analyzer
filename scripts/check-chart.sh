#!/usr/bin/env bash
# Tests the chart: it lints, both scopes render the right kind with a spec the CRD accepts (a key the CRD does not define is dropped
# by the API server without a word, so one is a failure here), the token reaches the pod as a file and never as a value, and a
# configuration that cannot work is refused when the chart is rendered, not when the pod fails.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
crds="$here/testdata/crds"   # copies of the two CRDs of Rampart (deploy/crds): refresh them when Rampart changes them
chart="$here/charts/rampart-analyzer-sonatype-oss-index"
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT

helm lint --strict "$chart" -f "$chart/ci/cluster-values.yaml" >/dev/null
helm lint --strict "$chart" -f "$chart/ci/namespace-values.yaml" >/dev/null
helm template r "$chart" -n tools -f "$chart/ci/cluster-values.yaml" > "$out/cluster.yaml"
helm template r "$chart" -n acme -f "$chart/ci/namespace-values.yaml" > "$out/namespace.yaml"

python3 -I - "$out" "$crds" <<'PY'
import sys, os, yaml
out, crds = sys.argv[1:3]
def docs(f): return [d for d in yaml.safe_load_all(open(os.path.join(out, f))) if d]
def crd_spec(name):
    d = yaml.safe_load(open(os.path.join(crds, name)))
    return d['spec']['versions'][0]['schema']['openAPIV3Schema']['properties']['spec']
types = {'string': str, 'integer': int, 'boolean': bool, 'object': dict, 'array': list}
def check(v, schema, path):
    t = schema.get('type')
    if t and not (isinstance(v, types[t]) and not (t == 'integer' and isinstance(v, bool))):
        raise AssertionError(f'{path}: {v!r} is not {t}')
    if 'enum' in schema: assert v in schema['enum'], f'{path}: {v!r} is not one of {schema["enum"]}'
    if t == 'object':
        props = schema.get('properties', {})
        for k in v: assert k in props, f'{path}.{k} is not in the CRD: the API server would drop it'
        for k, s in props.items():
            if k in v: check(v[k], s, f'{path}.{k}')
cluster, ns = docs('cluster.yaml'), docs('namespace.yaml')
kinds = lambda ds: sorted(d['kind'] for d in ds)
assert kinds(cluster) == ['ClusterExternalAnalyzer', 'Deployment', 'Service'], kinds(cluster)
assert kinds(ns) == ['Deployment', 'ExternalAnalyzer', 'NetworkPolicy', 'Service'], kinds(ns)
ca = next(d for d in cluster if d['kind'] == 'ClusterExternalAnalyzer'); na = next(d for d in ns if d['kind'] == 'ExternalAnalyzer')
assert 'namespace' not in ca['metadata'], 'a cluster resource has no namespace'
assert na['metadata']['namespace'] == 'acme' and na['metadata']['name'] == 'sonatype'
check(ca['spec'], crd_spec('clusterexternalanalyzer.yaml'), 'ClusterExternalAnalyzer.spec')
check(na['spec'], crd_spec('externalanalyzer.yaml'), 'ExternalAnalyzer.spec')
for a in (ca, na):
    s = a['spec']
    assert s['protocol'] == 'grpc' and s['service']['namespace'] == ('tools' if a is not na else 'acme') and s['service']['port'] == 50051 and s['enabled'] is True
    svc = next(d for d in (cluster if a is ca else ns) if d['kind'] == 'Service')
    assert s['service']['name'] == svc['metadata']['name'], 'the resource must name the Service the chart creates'
dep = next(d for d in cluster if d['kind'] == 'Deployment')
c = dep['spec']['template']['spec']['containers'][0]
env = {e['name']: e.get('value') for e in c['env']}
assert env['OSSINDEX_TOKEN_FILE'] == '/var/run/secrets/ossindex/token' and env['OSSINDEX_AUTH'] == 'auto' and env['OSSINDEX_BASE_URL'] == 'https://api.guide.sonatype.com' and 'OSSINDEX_USERNAME' not in env and 'ANALYZER_PURL_TYPES' not in env
assert not any('TOKEN' in k and k != 'OSSINDEX_TOKEN_FILE' for k in env), 'the token must not be an environment variable'
vol = next(v for v in dep['spec']['template']['spec']['volumes'] if v['name'] == 'token')
assert vol['secret']['secretName'] == 'sonatype-token' and vol['secret']['items'] == [{'key': 'token', 'path': 'token'}]
assert c['securityContext']['readOnlyRootFilesystem'] is True and dep['spec']['template']['spec']['automountServiceAccountToken'] is False
ndep = next(d for d in ns if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]
nenv = {e['name']: e.get('value') for e in ndep['env']}
assert nenv['OSSINDEX_AUTH'] == 'basic' and nenv['OSSINDEX_BASE_URL'] == 'https://ossindex.sonatype.org' and nenv['OSSINDEX_USERNAME'] == 'ada@example.com' and nenv['TLS_CERT_FILE'].endswith('tls.crt') and nenv['ANALYZER_PURL_TYPES'] == 'npm,maven'
print('chart ok: both scopes render a spec the CRDs accept; the token is a mounted file')
PY

refuse() { # refuse <why> <args...>: rendering must fail
  local why=$1; shift
  if helm template r "$chart" "$@" >/dev/null 2>&1; then echo "chart accepted: $why" >&2; exit 1; fi
}
refuse "no token Secret"
refuse "basic without a user name"            --set ossIndex.tokenSecret.name=s --set ossIndex.auth=basic
refuse "a tenant's analyzer elsewhere"       -n tools --set ossIndex.tokenSecret.name=s --set analyzer.scope=namespace --set analyzer.namespace=acme
refuse "an unknown scope"                     --set ossIndex.tokenSecret.name=s --set analyzer.scope=tenant
refuse "an http base URL"                     --set ossIndex.tokenSecret.name=s --set ossIndex.baseUrl=http://api.guide.sonatype.com
refuse "a batch over 128"                     --set ossIndex.tokenSecret.name=s --set ossIndex.batchSize=500
refuse "a network policy with no callers"     --set ossIndex.tokenSecret.name=s --set networkPolicy.enabled=true
echo "chart refuses what cannot work (7 cases)"
